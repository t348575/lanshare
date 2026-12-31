use std::collections::BTreeMap;

use chrono::DateTime;
use lanshare::{
    control::{ServiceView, ShareView},
    store::{AuditDecision, AuditEntry, Share, SharePatch},
};

pub fn share(view: &ShareView, now: i64) -> String {
    let share = &view.share;
    let mut lines = vec![format!(
        "{}  {} → {}",
        share.id,
        count(share.emails.len(), "member"),
        list(&share.services)
    )];
    lines.extend(share.emails.iter().map(|email| format!("  {email}")));
    lines.extend(view.urls.iter().map(|url| format!("  {url}")));
    lines.extend(view.link.iter().map(|link| format!("  send them {link}")));
    let from = if share.valid_from <= now {
        "now".to_owned()
    } else {
        minute(share.valid_from)
    };
    lines.push(if share.valid_until <= now {
        format!(
            "  expired {} ({} ago)",
            minute(share.valid_until),
            span(now - share.valid_until)
        )
    } else {
        format!(
            "  valid {from} → {} ({})",
            minute(share.valid_until),
            state(share, now)
        )
    });
    if let Some(providers) = &share.providers {
        lines.push(format!("  login with {}", list(providers)));
    }
    if let Some(page) = &share.landing_url {
        lines.push(format!("  opens {page}"));
    }
    if let Some(note) = &share.note {
        lines.push(format!("  note: {note}"));
    }
    printable(lines)
}

pub fn changes(patch: &SharePatch) -> String {
    let added = patch.add_members.iter().chain(&patch.add_services);
    let removed = patch.remove_members.iter().chain(&patch.remove_services);
    printable(
        added
            .map(|name| format!("  + {name}"))
            .chain(removed.map(|name| format!("  - {name}")))
            .collect(),
    )
}

pub fn revoked(share: &Share) -> String {
    printable(vec![format!(
        "{} revoked: {} → {}. Row retained for audit.",
        share.id,
        list(&share.emails),
        list(&share.services)
    )])
}

pub fn share_list(views: &[ShareView], all: bool, now: i64) -> String {
    let shown: Vec<&Share> = views
        .iter()
        .map(|view| &view.share)
        .filter(|share| all || share.valid_until > now)
        .collect();
    let hidden = views.len() - shown.len();
    let mut out = if shown.is_empty() {
        "no shares\n".to_owned()
    } else {
        shares(&shown, now)
    };
    if hidden > 0 {
        out += &format!("{hidden} expired, not shown; --all includes them\n");
    }
    out
}

fn shares(shares: &[&Share], now: i64) -> String {
    let rows = shares
        .iter()
        .map(|share| {
            vec![
                vec![share.id.clone()],
                vec![state(share, now)],
                vec![minute(share.valid_until)],
                share.emails.clone(),
                share.services.clone(),
                vec![share.note.clone().unwrap_or_default()],
            ]
        })
        .collect();
    table(
        &["ID", "STATE", "UNTIL", "MEMBERS", "SERVICES", "NOTE"],
        rows,
    )
}

pub fn services(services: &BTreeMap<String, ServiceView>) -> String {
    if services.is_empty() {
        return "no services\n".to_owned();
    }
    let rows = services
        .iter()
        .map(|(name, view)| {
            let service = &view.service;
            let scheme = if service.tls { "https" } else { "http" };
            vec![
                vec![name.clone()],
                vec![view.url.clone()],
                vec![format!(
                    "{scheme}://{}:{}",
                    service.backend_host, service.backend_port
                )],
                vec![service.host_override.clone().unwrap_or_default()],
            ]
        })
        .collect();
    table(&["NAME", "URL", "BACKEND", "BACKEND HOST NAME"], rows)
}

pub fn audit(entries: &[AuditEntry]) -> String {
    if entries.is_empty() {
        return "no entries\n".to_owned();
    }
    let or_dash = |value: &Option<String>| vec![value.clone().unwrap_or_else(|| "-".to_owned())];
    let rows = entries
        .iter()
        .map(|entry| {
            let decision = match entry.decision {
                AuditDecision::Serve => "serve",
                AuditDecision::Login => "login",
                AuditDecision::NotFound => "notfound",
            };
            vec![
                vec![time(entry.at, "%Y-%m-%d %H:%M:%SZ")],
                vec![decision.to_owned()],
                or_dash(&entry.email),
                or_dash(&entry.host),
                or_dash(&entry.source_ip),
                or_dash(&entry.share_id),
            ]
        })
        .collect();
    table(&["TIME", "DECISION", "WHO", "HOST", "FROM", "SHARE"], rows)
}

fn table(header: &[&str], rows: Vec<Vec<Vec<String>>>) -> String {
    let width = |column: usize| {
        rows.iter()
            .flat_map(|row| &row[column])
            .map(|cell| cell.chars().count())
            .chain([header[column].len()])
            .max()
            .unwrap_or_default()
    };
    let widths: Vec<usize> = (0..header.len()).map(width).collect();
    let line = |cells: Vec<&str>| {
        let padded: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect();
        padded.join("  ").trim_end().to_owned()
    };
    let mut lines = vec![line(header.to_vec())];
    for row in &rows {
        let height = row.iter().map(Vec::len).max().unwrap_or_default();
        lines.extend((0..height).map(|index| {
            line(
                row.iter()
                    .map(|cell| cell.get(index).map_or("", String::as_str))
                    .collect(),
            )
        }));
    }
    printable(lines)
}

fn printable(lines: Vec<String>) -> String {
    lines
        .iter()
        .map(|line| line.replace(char::is_control, "\u{fffd}") + "\n")
        .collect()
}

fn state(share: &Share, now: i64) -> String {
    if share.valid_until <= now {
        "expired".to_owned()
    } else if share.valid_from > now {
        format!("starts in {}", span(share.valid_from - now))
    } else {
        format!("{} left", span(share.valid_until - now))
    }
}

fn span(seconds: i64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3_600, seconds / 60);
    match (days, hours, minutes) {
        (2.., _, _) => format!("{days}d"),
        (_, 2.., _) => format!("{hours}h"),
        (_, _, 1..) => format!("{minutes}m"),
        _ => format!("{seconds}s"),
    }
}

fn minute(at: i64) -> String {
    time(at, "%Y-%m-%dT%H:%MZ")
}

fn time(at: i64, format: &str) -> String {
    DateTime::from_timestamp(at, 0)
        .map_or_else(|| at.to_string(), |at| at.format(format).to_string())
}

fn count(amount: usize, noun: &str) -> String {
    format!("{amount} {noun}{}", if amount == 1 { "" } else { "s" })
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        "nothing".to_owned()
    } else {
        items.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOON: i64 = 1_786_449_600;

    fn view(id: &str, from: i64, until: i64) -> ShareView {
        ShareView {
            share: Share {
                id: id.to_owned(),
                emails: vec![
                    "someone@example.com".to_owned(),
                    "mum@example.com".to_owned(),
                ],
                services: vec!["docs".to_owned()],
                providers: None,
                valid_from: from,
                valid_until: until,
                created_at: 0,
                created_by: None,
                note: None,
                landing_url: None,
            },
            urls: vec!["https://docs.share.example.net".to_owned()],
            link: None,
        }
    }

    #[test]
    fn a_share_reads_like_the_design() {
        assert_eq!(
            share(&view("k3ph2wqx", 0, NOON + 7 * 86_400), NOON),
            "k3ph2wqx  2 members → docs\n  someone@example.com\n  mum@example.com\n  \
             https://docs.share.example.net\n  valid now → 2026-08-18T12:00Z (7d left)\n"
        );
    }

    #[test]
    fn a_share_shows_the_link_to_send_when_there_is_one() {
        let mut view = view("k3ph2wqx", 0, NOON);
        assert!(!share(&view, NOON).contains("send them"));
        view.link = Some("https://go.example.net/k3ph2wqx".to_owned());
        assert!(share(&view, NOON).contains("\n  send them https://go.example.net/k3ph2wqx\n"));
    }

    #[test]
    fn the_list_hides_expired_shares_and_says_so() {
        let views = [
            view("livelive", 0, NOON + 7_200),
            view("upcoming", NOON + 600, NOON + 7_200),
            view("gonegone", 0, NOON),
        ];
        assert_eq!(
            share_list(&views, false, NOON),
            "\
ID        STATE          UNTIL              MEMBERS              SERVICES  NOTE
livelive  2h left        2026-08-11T14:00Z  someone@example.com  docs
                                            mum@example.com
upcoming  starts in 10m  2026-08-11T14:00Z  someone@example.com  docs
                                            mum@example.com
1 expired, not shown; --all includes them
"
        );
        assert!(share_list(&views, true, NOON).contains("gonegone  expired"));
    }

    #[test]
    fn terminal_escapes_are_neutralised() {
        let mut view = view("k3ph2wqx", 0, NOON);
        view.share.note = Some("\u{1b}[2J".to_owned());
        assert!(!share(&view, NOON).contains('\u{1b}'));
    }
}
