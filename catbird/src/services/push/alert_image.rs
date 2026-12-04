//! Which picture, if any, a push may show.
//!
//! The gateway never fetches a picture. It passes on the thumbnail address the
//! AppView already gave it, and the phone downloads it when the push arrives.
//!
//! Three rules decide whether an address is passed on:
//! - it must be a Bluesky CDN thumbnail (`allowed`), so a push can never make
//!   a phone contact an arbitrary host;
//! - the post and its author must carry no moderation label (`is_labeled`):
//!   nothing labeled is ever put on a lock screen;
//! - the recipient must have a reason to expect it (`may_show`): it is their
//!   own post, or it comes from an account they follow or subscribed to.

use serde_json::Value;

/// The key the picture's address travels under in the push.
pub const IMAGE_URL_KEY: &str = "imageUrl";

const MAX_URL_LEN: usize = 512;
const ALLOWED_HOSTS: [&str; 2] = ["cdn.bsky.app", "video.bsky.app"];

/// The address, if it is an https Bluesky CDN address of sane length.
pub fn allowed(url: &str) -> Option<String> {
    if url.len() > MAX_URL_LEN {
        return None;
    }
    let parsed = url::Url::parse(url).ok()?;
    let host_ok = parsed
        .host_str()
        .is_some_and(|host| ALLOWED_HOSTS.contains(&host));
    (parsed.scheme() == "https"
        && host_ok
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none())
    .then(|| parsed.to_string())
}

fn has_labels(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Array(labels)) => !labels.is_empty(),
        // Anything else is not the shape we know; treat it as labeled.
        Some(_) => true,
    }
}

/// Whether a post view (or an embedded `viewRecord`) or its author carries any
/// moderation label. Self-labels appear here too.
pub fn is_labeled(post_view: &Value) -> bool {
    has_labels(post_view.get("labels"))
        || has_labels(post_view.get("author").and_then(|a| a.get("labels")))
}

/// The first picture of an embed view: an image, a video poster, or the media
/// half of a quote-with-media. Link cards and quoted posts have none.
fn from_embed_view(embed: &Value) -> Option<String> {
    let thumb = match embed.get("$type").and_then(Value::as_str)? {
        "app.bsky.embed.images#view" => embed
            .get("images")?
            .as_array()?
            .first()?
            .get("thumb")?
            .as_str()?,
        "app.bsky.embed.video#view" => embed.get("thumbnail")?.as_str()?,
        "app.bsky.embed.recordWithMedia#view" => {
            return from_embed_view(embed.get("media")?);
        }
        _ => return None,
    };
    allowed(thumb)
}

/// The picture of a post view from `app.bsky.feed.getPosts`, unless the post
/// or its author is labeled.
pub fn from_post_view(post_view: &Value) -> Option<String> {
    if is_labeled(post_view) {
        return None;
    }
    from_embed_view(post_view.get("embed")?)
}

/// The picture of the post a direct message shares
/// (`app.bsky.embed.record#view`), unless that post or its author is labeled.
/// A direct message cannot carry a picture of its own.
pub fn from_shared_post(message_embed: &Value) -> Option<String> {
    if message_embed.get("$type").and_then(Value::as_str) != Some("app.bsky.embed.record#view") {
        return None;
    }
    let record = message_embed.get("record")?;
    if record.get("$type").and_then(Value::as_str) != Some("app.bsky.embed.record#viewRecord")
        || is_labeled(record)
    {
        return None;
    }
    from_embed_view(record.get("embeds")?.as_array()?.first()?)
}

/// Whether the recipient has a reason to expect this push's picture.
///
/// A like or repost shows the recipient's own post (or one they reposted). A
/// subscribed account is one they chose. A reply, a mention or a direct
/// message shows someone else's picture, so only from an account they follow.
/// A quote push is about the quoted post, not the quoter's, and shows none.
pub fn may_show(notification_type: &str, following: Option<bool>) -> bool {
    match notification_type {
        "like" | "via_like" | "repost" | "via_repost" | "activity_post" | "activity_reply" => true,
        "reply" | "mention" | "chat_message" => following == Some(true),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const THUMB: &str = "https://cdn.bsky.app/img/feed_thumbnail/plain/did:plc:a/bafy@jpeg";

    #[test]
    fn only_bluesky_cdn_https_addresses_pass() {
        assert_eq!(allowed(THUMB).as_deref(), Some(THUMB));
        assert!(allowed("https://video.bsky.app/watch/x/thumbnail.jpg").is_some());
        for bad in [
            "http://cdn.bsky.app/img/x",
            "https://cdn.bsky.app.evil.example/img/x",
            "https://evil.example/cdn.bsky.app/x",
            "https://user@cdn.bsky.app/img/x",
            "https://cdn.bsky.app:8443/img/x",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert_eq!(allowed(bad), None, "{bad}");
        }
        assert_eq!(
            allowed(&format!("https://cdn.bsky.app/{}", "a".repeat(600))),
            None
        );
    }

    #[test]
    fn the_first_picture_of_each_kind_of_embed_is_found() {
        let images = json!({"embed": {"$type": "app.bsky.embed.images#view",
            "images": [{"thumb": THUMB}, {"thumb": "https://cdn.bsky.app/second"}]}});
        assert_eq!(from_post_view(&images).as_deref(), Some(THUMB));
        let video = json!({"embed": {"$type": "app.bsky.embed.video#view", "thumbnail": THUMB}});
        assert_eq!(from_post_view(&video).as_deref(), Some(THUMB));
        let with_media = json!({"embed": {"$type": "app.bsky.embed.recordWithMedia#view",
            "media": {"$type": "app.bsky.embed.images#view", "images": [{"thumb": THUMB}]}}});
        assert_eq!(from_post_view(&with_media).as_deref(), Some(THUMB));
        let link = json!({"embed": {"$type": "app.bsky.embed.external#view",
            "external": {"thumb": THUMB}}});
        assert_eq!(from_post_view(&link), None);
        assert_eq!(from_post_view(&json!({})), None);
    }

    #[test]
    fn a_label_on_the_post_or_its_author_means_no_picture() {
        let embed = json!({"$type": "app.bsky.embed.images#view", "images": [{"thumb": THUMB}]});
        let clean = json!({"embed": embed, "labels": [], "author": {"labels": []}});
        assert!(from_post_view(&clean).is_some());
        let post_labeled = json!({"embed": embed, "labels": [{"val": "porn"}]});
        assert_eq!(from_post_view(&post_labeled), None);
        let author_labeled = json!({"embed": embed, "author": {"labels": [{"val": "!warn"}]}});
        assert_eq!(from_post_view(&author_labeled), None);
        let odd = json!({"embed": embed, "labels": "unexpected"});
        assert_eq!(from_post_view(&odd), None);
    }

    #[test]
    fn a_direct_message_shows_only_the_picture_of_a_clean_shared_post() {
        let shared = |labels: Value| {
            json!({"$type": "app.bsky.embed.record#view", "record": {
                "$type": "app.bsky.embed.record#viewRecord", "labels": labels,
                "author": {"labels": []},
                "embeds": [{"$type": "app.bsky.embed.images#view", "images": [{"thumb": THUMB}]}]}})
        };
        assert_eq!(from_shared_post(&shared(json!([]))).as_deref(), Some(THUMB));
        assert_eq!(
            from_shared_post(&shared(json!([{"val": "graphic-media"}]))),
            None
        );
        let blocked = json!({"$type": "app.bsky.embed.record#view",
            "record": {"$type": "app.bsky.embed.record#viewBlocked"}});
        assert_eq!(from_shared_post(&blocked), None);
        assert_eq!(
            from_shared_post(&json!({"$type": "chat.bsky.embed.joinLink#view"})),
            None
        );
    }

    #[test]
    fn someone_elses_picture_needs_a_follow() {
        for kind in [
            "like",
            "via_like",
            "repost",
            "via_repost",
            "activity_post",
            "activity_reply",
        ] {
            assert!(may_show(kind, None), "{kind}");
        }
        for kind in ["reply", "mention", "chat_message"] {
            assert!(may_show(kind, Some(true)), "{kind}");
            assert!(!may_show(kind, Some(false)), "{kind}");
            assert!(!may_show(kind, None), "{kind}");
        }
        for kind in ["quote", "follow", "something_new"] {
            assert!(!may_show(kind, Some(true)), "{kind}");
        }
    }
}
