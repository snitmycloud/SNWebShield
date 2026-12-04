"""The notification bell: recorded whether or not email is on, own alerts only, unread count, mark read."""
from app.core.time import utc_now
from app.db.session import SessionLocal
from app.models.website import Website
from app.services import alerts
from account_helpers import account_headers
from test_monitor import client, inbox, verified_site  # noqa: F401  (client is a fixture)

N = "/api/v1/notifications"


def raise_one(site_id, key="k"):
    with SessionLocal() as db:
        record = alerts.raise_alert(db, db.get(Website, site_id), "site_down_up", key, headline="Your website is down",
                                    what="It did not answer.", do="Check your server.")
        found = None if record is None else record.id
        db.commit()
        return found


def test_an_alert_is_in_the_bell_with_its_words_and_place(client):
    _, _, headers, site, domain = verified_site(client)
    first = raise_one(site)
    body = client.get(N, headers=headers).json()
    [item] = body["items"]
    assert body["unread"] == 1 and item["id"] == first and item["read"] is False
    assert item["title"] == "Your website is down" and item["website"] == domain
    assert item["message"] == "It did not answer.\nWhat to do: Check your server." and item["link"] == f"#/websites/{site}"


def test_the_bell_shows_the_event_when_email_for_that_type_is_off_and_does_not_repeat_it(client):
    _, email, headers, site, _ = verified_site(client)
    assert client.put("/api/v1/alerts/preferences/site_down_up", headers=headers, json={"enabled": False}).status_code == 200
    assert raise_one(site) is not None and raise_one(site) is None
    assert client.get(N, headers=headers).json()["unread"] == 1 and not inbox(email)


def test_mark_one_read_and_mark_all_read_up_to_what_was_shown(client):
    _, _, headers, site, _ = verified_site(client)
    first, second = raise_one(site, "a"), raise_one(site, "b")
    assert client.post(f"{N}/{first}/read", headers=headers, json={}).json()["unread"] == 1
    third = raise_one(site, "c")                                                     # arrives after the list was shown
    body = client.post(f"{N}/read-all", headers=headers, json={"up_to": second}).json()
    assert body["unread"] == 1 and {i["id"]: i["read"] for i in body["items"]} == {first: True, second: True, third: False}


def test_nobody_else_can_see_or_mark_a_notification(client):
    _, _, headers, site, _ = verified_site(client)
    mine = raise_one(site)
    _, _, other = account_headers(client)
    assert client.get(N, headers=other).json() == {"unread": 0, "items": []}
    assert client.post(f"{N}/{mine}/read", headers=other, json={}).status_code == 404
    assert client.post(f"{N}/read-all", headers=other, json={"up_to": mine}).status_code == 200
    assert client.get(N, headers=headers).json()["unread"] == 1


def test_signing_in_and_the_csrf_value_are_required(client):
    _, _, headers, site, _ = verified_site(client)
    mine = raise_one(site)
    no_csrf = {k: v for k, v in headers.items() if k.lower() != "x-csrf-token"}
    assert client.post(f"{N}/{mine}/read", headers=no_csrf, json={}).status_code in (401, 403)
    client.cookies.clear()
    assert client.get(N).status_code == 401


def test_a_removed_website_leaves_the_bell(client):
    _, _, headers, site, _ = verified_site(client)
    raise_one(site)
    with SessionLocal() as db:
        db.get(Website, site).removed_at = utc_now()
        db.commit()
    assert client.get(N, headers=headers).json() == {"unread": 0, "items": []}


def test_losing_verification_keeps_the_notifications(client):
    _, _, headers, site, _ = verified_site(client)
    raise_one(site)
    with SessionLocal() as db:
        db.get(Website, site).verification_status = "lost"
        db.commit()
    assert client.get(N, headers=headers).json()["unread"] == 1
