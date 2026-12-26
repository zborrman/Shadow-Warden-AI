# PayPlus sandbox checklist (Task 18)

The PayPlus callbacks in `warden/m2m_store/native_checkout.py` are read from PayPlus's public
documentation (docs.payplus.co.il: "Generate Payment Link", "Transaction Callback Response",
checked 2026-12-24) and from hand-written fixtures. None has been run against a real PayPlus
account. Until each item below has been run in the PayPlus sandbox (staging,
`restapidev.payplus.co.il`) and its callback body compared with the fixture, a PayPlus store shows
a warning that the callbacks are not checked yet (`PAYPLUS_SANDBOX_VERIFIED = False`). The warning does
not turn live payments off.

The fixtures live in `warden/m2m_store/tests/test_payplus_sandbox_fixtures.py`. They are **assumed
shapes**, not captures. When a sandbox body differs, change the fixture to the real shape (with every
name, card detail, ID number and e-mail replaced) and fix the parser, never the other way round. Raw
callback bodies are never stored by the platform, so a capture is copied by hand from the PayPlus
dashboard or a request log you control.

`scripts/payplus_capture.py` is such a log, for the owner's own computer: it receives a callback
through a temporary tunnel (`cloudflared tunnel --url http://127.0.0.1:8787`), writes the raw body
bytes and the `hash`, `user-agent` and `content-type` headers to `~/payplus-captures` (mode 0600;
a folder inside the repository is refused unless it is the git-ignored `payplus-captures/`), forwards
the same bytes with only those headers to the store's webhook URL, and answers with the gateway's
own status and body. Point the terminal's callback URL (System Settings) at the tunnel; the payment
page's own callback still goes to the gateway directly.

| # | Case | What to confirm |
|---|------|-----------------|
| S1 | Charge (J4) on a page made by `generateLink` | `transaction.payment_request_uid` equals the `page_request_uid` `generateLink` returned; `more_info` and `more_info_2` carry the order id; amount and currency as charged. |
| S2 | Buyer cancels on the payment page | No callback, or one with a non-`000` status that changes nothing. |
| S3 | Partial refund from the dashboard, invoice module on | `transaction_type` is `Refund`; which `more_info*` fields are echoed; how the amount is given. |
| S4 | The same callback delivered twice (retry, or page and terminal callback both set) | The second delivery has the same `transaction.uid` and is ignored. |
| S5 | Final refund of the remaining amount | The order turns `REFUNDED` once the refunds add up to the total. |
| S6a | A callback for a page this store did not make (no `cs_` order id, unknown page reference) | A refund: counted as unread (`sw_native_checkout_orders{status="unread"}`), nothing applied. A charge: answered `applied: false`, not counted. |
| S6a2 | A charge or refund whose `cs_` order id is ours but whose `payment_request_uid` is another page | A charge: refused with 409 `session_mismatch` before any change; not counted. A refund: not applied, logged as a warning and counted as unread. A refund with no page reference (dashboard, or by transaction uid) is placed by its order id within this store (owner, 2026-12-26; to be confirmed against the S1-S5 captures). |
| S6b | A callback signed with a previous secret, kept while an unfinished order opened with it exists (up to 3 days after that order's `expires_at`) | Confirms only an order that secret opened. For another order: a refund or dispute is counted as unread; a charge is answered `applied: false`, not counted. |
| S6c | A callback signed with a secret this store never had | Refused with 401; not counted as unread. |
| S7 | Declined card | Non-`000` status, nothing applied, the buyer can retry. |

Also confirm in the PayPlus dashboard where the callback URL is set (payment page or terminal) and
that the `hash` header is a base64 HMAC-SHA256 of the raw body with the secret key.

Only the owner flips `PAYPLUS_SANDBOX_VERIFIED`, in its own PR, after S1–S7 pass.
