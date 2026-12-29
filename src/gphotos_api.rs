#![allow(non_snake_case)]
#![allow(non_camel_case_types)]
#![allow(clippy::upper_case_acronyms)]
use core::str;
use image::DynamicImage;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{io::Read, sync::LazyLock, time::Duration};

/// Longest a whole call to Google may take. ureq waits for ever by default,
/// and four calls that hang would hold every worker thread.
const GOOGLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The HTTP client for every call to Google.
pub fn agent() -> &'static ureq::Agent {
    static AGENT: LazyLock<ureq::Agent> = LazyLock::new(|| agent_with_timeout(GOOGLE_TIMEOUT));
    &AGENT
}

fn agent_with_timeout(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .build()
        .into()
}

#[derive(Deserialize, Serialize, Eq, Hash, PartialEq, Debug, Clone)]
pub struct MediaMetadata {
    pub width: String,
    pub height: String,
}

#[derive(Deserialize, Serialize, Eq, Hash, PartialEq, Debug, Clone)]
pub struct MediaItem {
    pub id: String,
    pub productUrl: String,
    pub baseUrl: String,
    pub mimeType: String,
    pub mediaMetadata: MediaMetadata,
    pub filename: String,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct VideoMetadata {
    pub fps: Option<f64>,
    pub processingStatus: Option<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct PhotoMetadata {
    pub focalLength: Option<f64>,
    pub apertureFNumber: Option<f64>,
    pub isoEquivalent: Option<i32>,
    pub exposureTime: Option<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct MediaFileMetadata {
    pub width: i32,
    pub height: i32,
    pub cameraMake: Option<String>,
    pub cameraModel: Option<String>,
    pub photoMetadata: Option<PhotoMetadata>,
    pub videoMetadata: Option<VideoMetadata>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct MediaFile {
    pub baseUrl: String,
    pub mimeType: String,
    pub filename: String,
    pub mediaFileMetadata: MediaFileMetadata,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub enum Type {
    TYPE_UNSPECIFIED,
    PHOTO,
    VIDEO,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct PickedMediaItem {
    pub id: String,
    pub createTime: String,
    #[serde(rename = "type")]
    pub type_: Type,
    pub mediaFile: MediaFile,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PickedMediaItemList {
    // Google leaves empty fields out of its JSON.
    #[serde(default)]
    mediaItems: Vec<PickedMediaItem>,
    nextPageToken: Option<String>,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PollingConfig {
    pub pollInterval: String,
    pub timeoutIn: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PickingConfig {
    pub maxItemCount: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PickingSession {
    pub id: String,
    pub pickerUri: Option<String>,
    pub pollingConfig: Option<PollingConfig>,
    pub expireTime: String,
    pub pickingConfig: Option<PickingConfig>,
    pub mediaItemsSet: bool,
}

impl PickingSession {
    pub fn create(access_token: &str) -> Result<PickingSession, Box<dyn std::error::Error>> {
        let response = agent()
            .post("https://photospicker.googleapis.com/v1/sessions")
            .header("Authorization", format!("Bearer {}", access_token).as_str())
            .header("Content-Type", "application/json")
            .send_json(json!({}))?;
        Ok(response.into_body().read_json()?)
    }

    pub fn poll(
        access_token: &str,
        session_id: &str,
    ) -> Result<PickingSession, Box<dyn std::error::Error>> {
        let response = agent()
            .get(
                format!(
                    "https://photospicker.googleapis.com/v1/sessions/{}",
                    session_id
                )
                .as_str(),
            )
            .header("Authorization", format!("Bearer {}", access_token).as_str())
            .header("Content-Type", "application/json")
            .call()?;
        Ok(response.into_body().read_json()?)
    }

    pub fn list_picked(
        access_token: &str,
        session_id: &str,
    ) -> Result<Vec<PickedMediaItem>, Box<dyn std::error::Error>> {
        let mut picked_media_items: Vec<PickedMediaItem> = Vec::new();
        let mut page_token = "".to_string();
        loop {
            let mut query = vec![("sessionId", session_id)];
            if !page_token.is_empty() {
                query.push(("pageToken", page_token.as_str()));
            }
            let response: PickedMediaItemList = agent()
                .get("https://photospicker.googleapis.com/v1/mediaItems")
                .header("Authorization", format!("Bearer {}", access_token).as_str())
                .header("Content-Type", "application/json")
                .query_pairs(query)
                .call()?
                .into_body()
                .read_json()?;
            for picked_media_item in response.mediaItems {
                match picked_media_item.type_ {
                    Type::PHOTO => {
                        picked_media_items.push(picked_media_item);
                    }
                    _ => continue,
                }
            }
            match response.nextPageToken {
                Some(token) => page_token = token,
                _ => break,
            }
        }
        Ok(picked_media_items)
    }

    pub fn delete(
        access_token: &str,
        session_id: &str,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let response = agent()
            .delete(
                format!(
                    "https://photospicker.googleapis.com/v1/sessions/{}",
                    session_id
                )
                .as_str(),
            )
            .header("Authorization", format!("Bearer {}", access_token).as_str())
            .header("Content-Type", "application/json")
            .call()?;
        Ok(response.into_body().read_json()?)
    }
}

fn build_download_path(base_url: &str, width: i64, height: i64) -> String {
    if width > height {
        format!("{base_url}=w600-h448-d")
    } else {
        format!("{base_url}=w300-h448-d")
    }
}

fn download_image(
    path: &str,
    access_token: Option<&str>,
) -> Result<DynamicImage, Box<dyn std::error::Error>> {
    let mut request = agent().get(path);
    if let Some(token) = access_token {
        request = request.header("Authorization", format!("Bearer {}", token).as_str());
    }
    let mut response = request.call()?;

    let dimage = match response
        .headers()
        .get("Content-Length")
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .map(|d| {
            let mut buf: Vec<u8> = Vec::with_capacity(d);
            response
                .body_mut()
                .as_reader()
                .take(10_000_000)
                .read_to_end(&mut buf)
                .ok();
            buf
        })
        .and_then(|buf| image::load_from_memory(buf.as_slice()).ok())
    {
        Some(dimage) => dimage,
        None => {
            return Err(std::io::Error::other("(get_photo) Failed to dowload image").into());
        }
    };
    Ok(dimage)
}

pub fn get_photo(
    media_item: &MediaItem,
    access_token: Option<&str>,
) -> Result<DynamicImage, Box<dyn std::error::Error>> {
    let width = media_item.mediaMetadata.width.parse::<i64>()?;
    let height = media_item.mediaMetadata.height.parse::<i64>()?;
    let path = build_download_path(&media_item.baseUrl, width, height);
    download_image(&path, access_token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, time::Instant};

    #[test]
    fn a_google_call_that_hangs_is_given_up() {
        assert_eq!(
            agent().config().timeouts().global,
            Some(GOOGLE_TIMEOUT),
            "the shared client has no time limit"
        );
        // Accepts the connection (the backlog does) and never answers.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", silent.local_addr().unwrap());
        let started = Instant::now();
        assert!(
            agent_with_timeout(Duration::from_millis(200))
                .get(&url)
                .call()
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn an_empty_page_of_picked_items_parses() {
        let page: PickedMediaItemList = serde_json::from_str("{}").unwrap();
        assert!(page.mediaItems.is_empty());
    }
}
