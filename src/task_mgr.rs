use serde::Serialize;

use crate::gphotos_api::MediaItem;

use std::{
    collections::{BTreeMap, VecDeque},
    ops::Deref,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, LazyLock, Mutex},
    thread,
};

const MAX_TASK_THREADS: usize = 4;

pub static TASK_BOARD: LazyLock<SharedTaskBoard> = LazyLock::new(|| {
    let task_board = TaskBoard {
        tasks: BTreeMap::new(),
        next_task_id: 0,
    };
    log::info!("task board created");
    SharedTaskBoard(Mutex::new(task_board))
});

pub struct SharedTaskBoard(Mutex<TaskBoard>);

impl Deref for SharedTaskBoard {
    type Target = Mutex<TaskBoard>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl SharedTaskBoard {
    #[allow(unused_must_use)]
    pub fn initialise(&self) {
        self.lock().unwrap_or_else(|e| e.into_inner());
    }

    pub fn board_status(&self) -> Result<TaskBoardStatus, String> {
        // Recover from a poisoned lock like every other accessor: one panicked
        // worker must not turn the progress endpoint into a permanent 500.
        let task_board = self.lock().unwrap_or_else(|e| e.into_inner());
        let (pending_count, in_progress_count, completed_count, failed_count) = task_board
            .tasks
            .values()
            .fold((0, 0, 0, 0), |counts, task| match task.status {
                Status::Pending => (counts.0 + 1, counts.1, counts.2, counts.3),
                Status::InProgress => (counts.0, counts.1 + 1, counts.2, counts.3),
                Status::Completed => (counts.0, counts.1, counts.2 + 1, counts.3),
                Status::Failed => (counts.0, counts.1, counts.2, counts.3 + 1),
            });
        let total_steps = task_board.tasks.len() * 3;
        let current_step =
            pending_count + 2 * in_progress_count + 3 * (completed_count + failed_count);
        log::debug!(
            "task dashboard: total_steps: {}, current_step: {}, failed_count: {}",
            total_steps,
            current_step,
            failed_count
        );
        Ok(TaskBoardStatus {
            total_steps,
            current_step,
            failed_count,
        })
    }

    pub fn add_task(&self, action: Action) -> TaskId {
        let mut task_board = self.lock().unwrap_or_else(|e| e.into_inner());
        task_board.next_task_id += 1;
        let task_id = task_board.next_task_id;
        task_board.tasks.insert(
            task_id,
            BoardData {
                action,
                status: Status::Pending,
            },
        );
        task_board.next_task_id
    }

    pub fn set_board_data(&self, task_id: TaskId, status: Status) {
        let mut task_board = self.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(task) = task_board.tasks.get_mut(&task_id) {
            task.status = status;
        }
    }

    pub fn reset(&self) {
        let mut task_board = self.lock().unwrap_or_else(|e| e.into_inner());
        task_board.next_task_id = 0;
        task_board.tasks.clear();
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub enum Status {
    Pending,
    InProgress,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub enum Action {
    Add,
    Remove,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskBoardStatus {
    total_steps: usize,
    current_step: usize,
    failed_count: usize,
}

#[derive(Debug)]
pub enum TaskData {
    MediaItemWithToken(MediaItem, String),
    String(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskBoard {
    tasks: BTreeMap<TaskId, BoardData>,
    next_task_id: TaskId,
}

#[derive(Debug, Clone, Serialize)]
pub struct BoardData {
    pub action: Action,
    pub status: Status,
}

type TaskId = usize;

#[derive(Debug)]
pub struct Task {
    pub id: TaskId,
    pub data: TaskData,
}

/// Run every task on up to four threads, in the background.
///
/// `work` returns the reason a task failed. Whatever happens to it, a panic
/// included, its task ends as completed or failed: the browser polls the board
/// until no task is left unfinished, so one that never ends would keep it
/// waiting for good.
pub fn run_in_background<F>(tasks: Vec<Task>, work: F)
where
    F: Fn(TaskData) -> Result<(), String> + Send + Sync + 'static,
{
    let threads = tasks.len().min(MAX_TASK_THREADS);
    let queue = Arc::new(Mutex::new(VecDeque::from(tasks)));
    let work = Arc::new(work);
    for _ in 0..threads {
        let queue = queue.clone();
        let work = work.clone();
        thread::spawn(move || {
            loop {
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                let Some(task) = next else { break };
                TASK_BOARD.set_board_data(task.id, Status::InProgress);
                let result = catch_unwind(AssertUnwindSafe(|| work(task.data)))
                    .unwrap_or_else(|_| Err("panicked".to_string()));
                TASK_BOARD.set_board_data(
                    task.id,
                    match result {
                        Ok(()) => Status::Completed,
                        Err(reason) => {
                            log::error!("(task {}) {reason}", task.id);
                            Status::Failed
                        }
                    },
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn every_task_ends_even_when_the_work_panics() {
        TASK_BOARD.reset();
        let tasks = (0..20)
            .map(|n| Task {
                id: TASK_BOARD.add_task(Action::Add),
                data: TaskData::String(n.to_string()),
            })
            .collect();
        run_in_background(tasks, |data| match data {
            TaskData::String(s) if s == "3" => panic!("bad photo"),
            TaskData::String(s) if s == "5" => Err("no such photo".to_string()),
            _ => Ok(()),
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = TASK_BOARD.board_status().unwrap();
            if status.current_step == status.total_steps {
                assert_eq!((status.total_steps, status.failed_count), (60, 2));
                return;
            }
            assert!(Instant::now() < deadline, "unfinished tasks: {status:?}");
            thread::sleep(Duration::from_millis(5));
        }
    }
}
