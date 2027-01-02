"""HTTP assertions for gift presentation on the existing subscription."""
import base64
import json
from pathlib import Path


def decode_gift(header):
    assert header.startswith("base64:")
    return base64.b64decode(header[7:]).decode()


def assert_generated_greeting(text, name):
    """The per-account presentation must use the existing public greeting pool."""
    corpus = json.loads(
        (Path(__file__).resolve().parents[3] / "config/greetings.json").read_text()
    )
    weekdays = (
        "воскресенье", "понедельник", "вторник", "среду",
        "четверг", "пятницу", "субботу",
    )
    expected = {
        line.replace("{name}", name).replace("{weekday}", weekday)
        for pool in corpus.values() for line in pool if "{name}" in line
        for weekday in weekdays
    }
    assert text in expected, "gift greeting must come from the existing name-aware corpus"


def check_subscription_gift(sql, subscription, token, plain, route):
    assert route.startswith('happ://routing/onadd/')
    assert base64.b64decode(subscription(token,'v2ray','second')[0])==plain
    assert subscription(token,'happ')[0]==route.encode()+b'\n'+plain
    # Private fixture data only; the Rust runtime reads updates without a restart.
    sql("""update accounts set subscription_gift =
        '{"name":"Тест","signature":"Тестовая подпись","hints":["Проверьте Wi-Fi."],
          "festive_through":"9998-12-31"}' where role='user'""")
    plain_with_gift, gift_headers = subscription(token,'plain',gift=True)
    assert plain_with_gift == plain and gift_headers['routing'] == route
    assert gift_headers['cache-control'] == 'no-store'
    assert decode_gift(gift_headers['profile-title']) == '🎄 BezVPN'
    shared = json.loads(decode_gift(gift_headers['bez-gift-v1']))
    assert_generated_greeting(shared['greeting'], 'Тест')
    happ_with_gift, happ_headers = subscription(token,'happ',gift=True)
    assert happ_with_gift == route.encode()+b'\n'+plain
    assert 'bez-gift-v1' not in happ_headers
    assert decode_gift(happ_headers['announce']) == '\n'.join(
        [shared['greeting'], shared['hint'], '— '+shared['signature']])
    _, missing_headers = subscription('missing','plain',expected=404,gift=True)
    assert 'bez-gift-v1' not in missing_headers
    sql("""update accounts set subscription_gift = jsonb_set(
        subscription_gift,'{festive_through}','"2020-01-01"') where role='user'""")
    _, expired_headers = subscription(token,'plain',gift=True)
    assert expired_headers['profile-title'] == 'BezVPN'
    expired = json.loads(decode_gift(expired_headers['bez-gift-v1']))
    assert 'festive_until_ms' not in expired
    assert_generated_greeting(expired['greeting'], 'Тест')
    sql("update accounts set subscription_gift=null where role='user'")
    restored, restored_headers = subscription(token, "plain", gift=True)
    assert restored == plain
    assert restored_headers["profile-title"] == "BezVPN"
    assert "bez-gift-v1" not in restored_headers
