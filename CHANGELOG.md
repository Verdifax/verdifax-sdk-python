# Changelog

## 1.24.0

- **A refusal that was sent again stays in its job.** From verifier v0.53.0's server release on, when a job step is sent again after the account's program check refused it, the server seals the refusal's receipt hash in the later run's job block as `blocked_attempt_hash`, whether or not the later step named the refusal. `verdifax-verify --job` then fails a job folder that lacks the refusal. `job.step` sends what it sent before.
- **Only the server states it.** A job block that carries `blocked_attempt_hash` is refused before anything is sent, with a message that says so, and the server refuses a request that sends it.
- **Deleted steps.** `DeletedJobLinks` has `blocked_attempt_hash`, which a deleted step's tombstone keeps, and a tombstone whose `blocked_attempt_hash` is not a 64 character lowercase hex hash is refused.
- **Which verifier.** The README now says to use the latest release of `verdifax-verify` where it named an older one as enough. v0.52.0 and earlier refuse a record that carries `blocked_attempt_hash`.
- The user agent is `verdifax-python/1.24.0`.

## 1.23.2

- **Version only.** Every call and every line of text is as in 1.23.1. The four SDKs move together, and the Go SDK's 1.23.2 corrects its package documentation.
- The user agent is `verdifax-python/1.23.2`.

## 1.23.1

- **Text only.** Every call behaves as in 1.23.0. This release corrects the README and the reference text for what the server does today.
- **Program check refusal.** A run the account's program check refuses is refused before transport, leaving only its sealed deny receipt: a `run.refused` event in the feed, whose deny receipt has `fired_rule_id` `program_check`. The text no longer says such a run leaves no record.
- **A refused step sent again.** A job step the program check refused may be sent again under the same step id while no other step follows it. `job.step` then records the later run under that step id, and `verdifax-verify --job` v0.52.0 and later lists the refusal as a blocked attempt.
- **Rules in force at the seal.** The receipt of a refused, halted or failed run may carry `rules_at_seal` too, under the same condition as a `run.sealed` entry, in its `receipt_context`.
- **Hardware requirement.** A determinism check takes no hardware report, whatever the requirement, and its records disclose no hardware requirement.
- **Program hardware class.** `SEV_SNP_VM` means the program runs only on a server that can make hardware reports; whether a run must carry a verified one is the account's hardware requirement. The text no longer says a run of such a program must carry one.
- The user agent is `verdifax-python/1.23.1`.

## 1.23.0

- **Rules in force at the seal.** The entry of a `run.sealed` feed event carries `rules_at_seal`, present only when the account's hardware requirement or program check changed, or the program record the run named was revoked, while the run was in flight. `hardware` and `program_check` are both present whenever the field is, each with its `value` and `source` (`account`, `default` or `server`), and state the rules in force when the run was sealed; `program_record` is present only with the value `revoked`. The run's own record still states the rules it started with. The feed is read as the server sends it, so `get_signals()` returns the entry with the field unchanged.
- The user agent is `verdifax-python/1.23.0`.

## 1.22.0

- **The account's own program list.** `register_account_program(program_id, program_version, program_hash, hardware_class, routes)` adds a program record to the account's list, `revoke_account_program(record_hash)` revokes one and `list_account_programs()` reads the list and the account's program check. The owner key's request key signs `program.registered` or `program.revoked` over the record's hash, which the client computes (`program_record_hash`, the server's `registry.RecordHash`) and checks against the server's answer.
- **Program-check setting.** `set_account_setting("program-check", value)` takes `required` (a run must name an active record of its own account's list by its `registry_record_hash`, or it is refused before transport) or `not_required` (a run takes its program as stated, and its record says so). An account that has not chosen follows the server; production's default is `required`. `get_account()` returns `program_check`, with its `value` and `source`; `verdifax-verify` v0.50.0 and later checks the requirement each record discloses.
- The user agent is `verdifax-python/1.22.0`.

## 1.21.0

- **Restore-gap setting.** `set_account_setting("skip-gaps-after-clean-handoff", value)` sets whether the account skips its restore gaps after a handoff that lost nothing: the machine that stopped did so in order, and the restored database holds every place it had. `value` is `blocked` (the default: every chain gets its gap after every restore) or `allowed`. The owner key's request key signs `setting.skip_gaps_after_clean_handoff`, like the other settings.
- `get_account()` returns `skip_gaps_after_clean_handoff`, `allowed` or `blocked`; `verdifax-verify` v0.49.0 and later knows the change.
- The user agent is `verdifax-python/1.21.0`.

## 1.20.0

- **Hardware setting.** `set_account_setting("hardware", value)` sets whether the account's runs must carry a verified hardware report. `value` is `required` (a run whose hardware report fails halts with no record, leaving only its sealed failure receipt), `not_required` (such a run seals without one, and its record says so) or `required:aws-sev-snp` (required, and only from that platform). The owner key's request key signs `setting.hardware`, like the other settings. A value the server refuses is refused before sending; `check_hardware_setting` is the check.
- `get_account()` returns `hardware`: the requirement the account's runs run under, `value` and `source` (`account` when the owner chose it, `default` when the owner has not, `server` when the server requires hardware for every run).
- Each run's record discloses the requirement it ran under as `execution_record.hardware_requirement`; `verdifax-verify` v0.48.0 and later checks it.
- The user agent is `verdifax-python/1.20.0`.

## 1.19.0

Retry-After is honored, inputs the SDK refuses before sending are checked by one rule in all four SDKs, a failed job step is given back, and webhook headers are read the same way everywhere. Answers that are not what the server sends raise the SDK's own error.

- **Jobs.** `Job.step` and `AsyncJob.step` record a step only when its run sealed a record, or its 422 carries a stored deny, halt or attestation-gap receipt (a receipt with a `run_id` above 0). A run that failed is not recorded: the server gives its job step back, so the next step follows the step before, and the failed step can be sent again under the same step id.
- **Jobs.** A failed run at a decision stage (PEPG, CCV, MACC, AIVP_T4 or PEPG_ADMISSION) is no longer recorded as a job step, nor is a receipt the server could not store (`run_id` 0 or missing); `APIError.sealed_receipt` names the sealed receipt an error carries.
- **Retries.** A retryable answer (429, 502, 503 or 504 to GET, HEAD or OPTIONS) with a `Retry-After` of whole seconds is tried again no sooner than it says. Over 60 seconds, the answer is raised at once as the usual `APIError`. Any other `Retry-After` form keeps the backoff.
- **Client settings.** A negative or NaN `timeout` or `retry_base_delay`, and a `max_retries` that is not a whole number, raise `ValidationError` when the client is built, `VERDIFAX_TIMEOUT_MS` included. A timeout of 0 means the 90 second default, as in Go. `api_key=""` sends no key; only `None` reads `VERDIFAX_API_KEY`.
- **New: `verdifax.async_from_env(...)`** builds an `AsyncVerdifaxClient` from the environment, with the same arguments as `from_env`.
- **New error types.** `AuthError` (401) and `NotFoundError` (404) are exported; both are `APIError`. The section 0 hash helpers raise `ValidationValueError`, a `ValidationError` that is also a `ValueError`, for a missing or non-text `envelope_id` or `sequence_id`, so code that catches either type keeps working.
- **Answers.** A 2xx answer whose body is not JSON, or an empty 2xx answer on a route that answers JSON, raises `VerdifaxError` naming the route; PDF and CSV downloads are unchanged. An error answer whose body is not JSON has `response_body` set to None. `execute_batch` raises `VerdifaxError` unless the answer holds one result object per run, each at its own index. `get_run_report` and `admin_erase` raise `VerdifaxError` when the answer has no `report` or `deletion_receipt`, where they raised `KeyError`.
- **Runs pages.** `RunList.total` is None when a page carries no total (`list_runs`, `search_runs` and `list_account_runs`, both clients). The server always sends it, so real answers read as before.
- **Inputs refused before sending,** with `ValidationError`: an empty payload with no `payload_text`; a batch run that carries both `payload` and `payload_text`; batch runs that are not a list or tuple; an `attested_context` that is not an `AttestedContext` in `attest` and `execute` (a batch run still takes a mapping); an empty policy document; a share token that is empty, `.` or `..`; and a `govern` answer that is not UTF-8 text.
- **Async `attest`** takes `reproducibility_context` before `ai_output_text`, the order of sync `attest` and async `execute`. A caller who passed `ai_output_text` as the sixth positional argument passes it by name now; the type check refuses the old call instead of sealing the wrong field.
- **Signing.** A request with no `program_id` is refused with `ValidationError` (`sign_body` also needs `route_id` and `registry_record_hash`), where it raised `KeyError`. A request preimage field holding a zero byte is refused. `policy_activation_signature` needs a `chain_id`. `signoff_preimage` and `signal_event_hash` make the R SDK's checks: 64 lowercase hex hashes, a run id and a sequence of 1 or more, a target kind of record, receipt or job with a `job_id` only on a job, a decision of approve or reject, and an account such as `account-7`.
- **Webhooks.** `verify_webhook` reads a header given twice with the same value once, and refuses two different values. `webhook-signature` lines are joined with a space, so any `v1` entry may match. `webhook-timestamp` is ASCII digits, leading zeros allowed, up to 9223372036854775807, and is still checked against the tolerance. A `whsec_` secret is accepted with or without its base64 `=` padding. The four SDKs read webhooks by these rules.
- **Other fixes.** `rule_in_force` raises `ValidationError` for a policy history given as text that is not JSON. `delete_webhook` raises `VerdifaxError` when the listed webhook has no url. `capture_environment` leaves the dependency list null when it cannot be read, as the docs say, instead of an empty list.
- **`verdifax shadow`.** A CSV that is not UTF-8 prints an error naming the byte and exits 2. A row with more cells than the header is a failed row, and the run goes on. Progress reads `N/total rows processed (S sealed, F failed)`.
- `tests/sdk-parity.json` notes where the four SDKs differ on purpose: the constructor's key from the environment, a call with no key, and how the timeout counts retries.
- The README says the owner-reads setting also opens attestation receipts, and the shared board summary vector is counted under counting rules v3.
- The user agent is `verdifax-python/1.19.0`.

## 1.18.0

The owner-reads setting.

- `set_account_setting` takes `owner-reads`: while `allowed`, the owner key opens the record, receipts and reports of every run of its account; it is `blocked` until the owner allows it, so every account reads as it did. The change is signed by the owner key's request key over `setting.owner_reads` and sealed in the account's feed; `verdifax-verify` v0.40.0 reads it. `get_account` reports it as `owner_reads`. Needs the server that accepts it.
- The user agent is `verdifax-python/1.18.0`.

## 1.17.0

Account stop, declared data use, declared client, tool allowlists and the round 64 feed kinds. Each needs a server whose round 64 release is on; until then the server refuses the new fields and routes with 409, and every existing call works as before.

- `stop_account(signoffs="accept", webhooks="continue", reason=None, *, unsigned=False, key_id=None, account_id=None)` places the owner's stop with `POST /account/stop`. While any stop stands, new runs are refused with a sealed deny receipt (code `ACCOUNT_STOPPED`); runs in progress finish; no key is revoked or changed. By default the owner key's request key signs the stop over `account_stop_subject(...)` with the change `account.stopped`; `unsigned=True` sends it unsigned, and the record seals that it is the server's word. A member key its owner granted `account_stop` sends only an unsigned stop. The owner key's id comes from `key_id`, or from `GET /account/keys` when the account has exactly one active owner key.
- `resume_account(lifts_sequence=None, reason=None, *, key_id=None, account_id=None)` lifts the owner's stop with `POST /account/resume`, always signed (`account.resumed`); without `lifts_sequence` it reads the owner's stop from `get_account_stop()`. It never lifts Verdifax's stop.
- `get_account_stop()` reads `GET /account/stop`. `admin_stop_account(account_id, ...)` and `admin_resume_account(account_id, lifts_sequence=None, reason=None)` place and lift Verdifax's own stop (admin key). Every stop and resume checks the sealed `verdifax.account-stop.v1` record in the answer against what was sent, or raises `VerdifaxError`.
- `set_account_setting` takes `verdifax-stop` (`allowed` or `blocked`), signed over `setting.verdifax_stop`: while blocked, Verdifax cannot place its own stop.
- A sign-off refused during a stop whose scope refuses sign-offs raises `SignOffRefusedError`, an `APIError`, carrying the sealed `verdifax.signoff-refusal.v1` record in `signoff_refusal`, checked to name the sign-off sent. Every other 409 is raised as before.
- `policy_context` takes `data_use`: `purpose` and `basis` codes, up to 20 `categories` codes and an optional `reference`. `verdifax.validate_data_use(value)` checks it as the server does, and `verdifax.hmac_sha256_reference(key, id)` computes the reference on your machine (a key of at least 32 bytes), so the identifier itself is never sent. Verdifax seals the declaration as made and does not check it. The shared vector `tests/sdk-data-use-vector.json` fixes these answers for the four SDKs.
- `attested_context` takes `client_name` and `client_version`, the AI assistant's own declared name and version: each at most 128 bytes of printable ASCII with no leading or trailing space, sealed as declared, not verified.
- `create_account_key(name, expires_at=None, allowed_tools=None)` grants a member key a tool allowlist (verdifax-mcp tool names and `account_stop`; owner powers and approver keys are never granted), checked before sending, and checks the answer carries it sorted. `get_allowed_tools()` reads the key's allowlist from the `X-Verdifax-Allowed-Tools` header of `GET /stats`, `None` when it has none.
- `SIGNAL_KINDS` adds `account.stopped`, `account.resumed`, `setup.changed`, `review.due`, `signoff.target_passed` and `signoff.refused`, so a webhook may name them. A feed is still read as the server sends it, and a kind this SDK does not know passes through. `pending_signoffs` never counts a `signoff.refused` entry as an approval. `SetupChangeRecord`, `PolicyReviewDueRecord`, `AccountStopRecord` and `SignOffRefusalRecord` type the new records; a `run.sealed` entry carries `setup_hash` when the policy in force watches the setup. The shared vector `tests/sdk-account-stop-vector.json` fixes the stop subject, its signature, the allowlist and the kinds for the four SDKs.
- `create_summary(from_, to)`, `list_summaries(limit=None)`, `get_summary(id)` and `download_summary_report(id)` (owner key) seal and read period summaries, `verdifax.period-summary.v1`, typed as `PeriodSummary` and `SummaryAnswer`; `get_response_times(from_, to, target=None, pack=False)` reads the response-time report, `verdifax.response-times.v1`, typed as `ResponseTimesReport`. Each is returned as the server sent it and checked only for its form, id and hash; the SDK never recounts it, and `verdifax-verify` does. A report download that is not a PDF raises `VerdifaxError`. The shared vector `tests/sdk-board-summary-vector.json`, built by the server's own counting code, holds the answers the four SDKs read.
- `SignOffTargetPassedRecord` types the entry of a `signoff.target_passed` event, and `SealedTarget` a run's sealed `signoff_target` and a receipt context's `response_target`.
- `verdifax.rule_in_force(document, policy_history=None)` reads the policy change each decision in a record bundle or receipt answer was made under, and for a refusal for missing fields that names none, the change in force at its clock in the given history, compared to the nanosecond. The shared vector `tests/sdk-rule-in-force-vector.json` fixes its answers for the four SDKs.
- The user agent is `verdifax-python/1.17.0`.

## 1.16.0

Webhook changes signed by the owner and sealed in the feed.

- From verifier v0.35.0's server release on, a webhook is added and removed only with its record in the account's feed: an `account.changed` event, `webhook.subscribed` or `webhook.deleted`, decided by the owner and signed by the owner key's request key over the webhook's value, `sha256=` and the SHA-256 of the address exactly as sent, then ` kinds=` and the kinds sorted and joined with commas, or `all`. The record never holds the address, which can carry a token, so Verdifax, which never holds the owner's request key, cannot add a destination for the account's events. The server refuses an address not sent in the form it stores, with a 400 naming that form.
- `create_webhook(url, types=None, account_id=None)` and `delete_webhook(id, account_id=None)`, sync and async, sign the change with the client's `signing_key`, the owner key's request key, and raise `ValidationError` before anything is sent without one. `delete_webhook` reads the subscription from `list_webhooks()` and signs its value; an id the account holds no live webhook with raises `VerdifaxError` before the removal is sent. Both check the record in the answer: it must carry the change, the value, `decided_by` `owner` and the signature sent, with this client's public key, or they raise `VerdifaxError`.
- `verdifax.webhook_value(url, types)` returns the value; it makes no request. The shared vector `sdk-webhook-change-vector.json` fixes the value for the four SDKs, the server and the verifier, and a test here reads it.
- The owner-replacement setting's description now says that, from verifier v0.35.0's server release on, Verdifax also cannot clear the owner key's request key while the owner blocks owner-key replacement.
- The user agent is `verdifax-python/1.16.0`.

## 1.15.0

Request-key changes sealed in the feed, and the feed's head statement.

- The server now seals each registration, rotation and clear of a customer key's request key in the account's feed as an `account.changed` event, decided by the account's side (`owner`), in one transaction with the change. The two new actions are `request_key.registered`, whose `value` is the new public key, and `request_key.rotated`, whose `value` is the new public key and whose `request_key_approval` is the replaced key's approval (`public_key`, `signature`, `signed_at`, `nonce`), signed over the same request-key change bytes `rotate_request_key` already signs. A `request_key.cleared` its holder made carries the approval over the empty key; one Verdifax made is decided by `verdifax_admin` and carries none, as before. `verdifax-verify --signals` follows each key's chain from its registration. `register_request_key`, `rotate_request_key`, `clear_request_key`, `register_account_request_key` and `clear_account_request_key` send the same bodies as before. The feed's events are read as the server sends them, every field kept, and `pending_signoffs` and `follow_signals` take the new changes in stride; tests hold the approvals to the bytes the server checks.
- `rotate_account_request_key(new_signing_key)` (owner key) replaces the owner key's request key with `POST /account/request-key`, as `rotate_request_key` does on the API key's route and with the same code: the new key's proof, the current key's approval of the change, the switch to the new key only after a 2xx, and the current key kept after a refusal. The rotation is sealed in the feed as `request_key.rotated`, completing the owner key's request-key chain.
- When another change to the request key came first, those six calls now get a 409 from the server, "the request key changed since this change was signed". The client raises `APIError` with the server's message and status 409, sends the request once, and keeps its signing key.
- `get_signals` returns `head` on a page that reaches the feed's end: the feed's head statement, `verdifax.feed-head.v1`, with the account, the feed's highest event (`sequence`) and that event's hash (`head_hash`), `stated_at`, `head_statement_hash` and its public-log `anchor`. `verdifax-verify --signals` checks a saved feed against it. The page is returned as the server sent it; a head with a missing or malformed field raises `VerdifaxError`. `verdifax.FEED_HEAD_FORM` names the format, and `verdifax.FeedHead` types it.
- `follow_signals(after=0, wait=25, as_owner=False, on_head=None, after_event_hash=None)` now returns a `SignalFollower`, and an `AsyncSignalFollower` on `AsyncVerdifaxClient`: iterate it as before, with `for` or `async for`, and stop by leaving the loop or with `close()` or `aclose()`. A head is never yielded as an event. The follower keeps a head only once every event on its page has been handled (the loop asked for the item after the page's last event), only when its `sequence` is that page's `next_after` and its `head_hash` is the `event_hash` of the last event handled, and only when it is another statement than the one kept, at the same event or a later one: a head repeated on idle reads is not kept again, and a fresh statement for the same event, made after the server's five-minute reuse, replaces it. Before an event is handled, the last event handled is event `after`: pass `after_event_hash`, the `event_hash` of that event as you saved it, and a follower resuming at the feed's end keeps the head it is served; without it, no head is kept until an event is handled. A non-empty `after_event_hash` that is not 64 lowercase hex characters raises `ValidationError` before anything is sent. The kept head is in the follower's `head`, also after the loop stops; each newly kept head is passed to `on_head`; and an error raised while following carries it as `head`, beside `last_sequence` and `after_event_hash`, the `event_hash` of the last event finished (or the one given, when none was; `None` when neither), so a caller resumes with both values. The rule is shared by the four SDKs, and a test runs every case of the shared vector `tests/sdk-feed-head-vector.json` on both followers.
- A run-deletion tombstone is typed as `verdifax.RunDeletion`, `log_entries` a list of strings (the deleted record's public-log entries, as decimal text so no number is rounded). On a job step deleted since this server release it carries `job_links`, typed as `verdifax.DeletedJobLinks`, present even when empty: the step's `previous_record_hashes` (at most 64) and `external_previous` (at most 16), each sorted distinct 64 lowercase hex hashes, and `final`, each left out when empty or false. Older tombstones carry none. `delete_run` and `admin_delete_run` check the tombstone in their answer, and `get_signals` and `follow_signals` check the tombstone in an event's `data.deleted`: one that is not an object, whose `run_id` is not a whole number, whose `log_entries` is not a list of strings, or whose `job_links` breaks that shape or appears without a `job_id` raises `VerdifaxError`. Every value is kept as the server sent it, so a saved page or answer keeps every field.
- `pending_signoffs(events)` leaves a run out once its `run.deleted` event appears, at any place, as before; a deleted run's `run.sealed` event keeps its own entry. A `run.sealed` or `run.deleted` event that names no run raises `VerdifaxError`, as before, and so now does one whose `run_id` is 0 or less. The shared vector `tests/sdk-pending-signoffs-vector.json` fixes these answers for all four SDKs, and a test runs every case through `get_signals` and `follow_signals`, sync and async. A refused, halted or failed run's receipt event whose record was deleted, served with `entry` `None` and the tombstone in `data["deleted"]`, is not read for runs.
- The user agent is `verdifax-python/1.15.0`.

## 1.14.0

Owner settings, record deletion, owner-key replacement, and run bodies read strictly.

- `ExecutionManifest` keeps every field the server sends: the fields it types as attributes, and every other sealed field (policy gate, AI review, budget, ledger, account and job fields among them) in `model_extra`, where earlier releases dropped them when a response was read.
- `set_account_setting(setting, value, account_id=None)` (owner key) sets one of the owner's two blocks on Verdifax with `PUT /account/settings/{setting}`. `setting` is `owner-replacement` or `verdifax-deletion`, and `value` is `allowed` or `blocked`; anything else raises `ValidationError` before anything is sent. While `owner-replacement` is blocked, Verdifax cannot replace or revoke the owner key. While `verdifax-deletion` is blocked, Verdifax cannot delete one of the account's records. The answer's `account_change` is `None` when the value was already set.
- `delete_run(run_id, record_hash, account_id=None)` (owner key) deletes one of the account's records with `POST /account/runs/{id}/delete`. `record_hash` is the record's hash: a completed run's `record_hash`, or a stopped run's receipt hash. The record's tombstone stays in the account's feed.
- Both are signed on this machine by the owner key's request key, the client's `signing_key`, over `verdifax.owner-change-signature.v1`, the account's label (read from `GET /account` unless `account_id` is given), the change (`setting.owner_replacement`, `setting.verdifax_deletion` or `run.deleted`), its subject (the value, or `RUN_ID:RECORD_HASH`), the time and a fresh nonce. The record seals the signature. Verdifax never holds the owner's request key, so it cannot make a signature with it, and `verdifax-verify --signals --owner-request-key` confirms every owner change in the feed was signed with the owner's key. A client with no `signing_key` raises `ValidationError` before anything is sent. The client checks the sealed record in the answer carries what was sent, `decided_by` `owner` and the owner's signature with this client's public key, and raises `VerdifaxError` otherwise, as `sign_off` does. `verdifax.owner_change_preimage(account, change, subject, signed_at, nonce)` returns the signed bytes and makes no request. A test holds its signature to the vector every SDK checks, computed with the server's Go code.
- `admin_delete_run(run_id)` and `admin_replace_owner_key(account_id)` (admin key) delete a record as Verdifax, and start the replacement of a lost owner key, on the owner's written request, by emailing a one-time link. `account_id` is the account's number. The answer never holds the link or a key. The server refuses both while the owner blocks them.
- `get_account()` returns `owner_replacement` and `verdifax_deletion`, each `allowed` or `blocked`.
- The signal feed carries two new kinds, `account.changed` and `run.deleted`, and `verdifax.SIGNAL_KINDS` lists them. Each records who decided. A key change may now be `verdifax.key-change.v2`, which carries `decided_by`. Webhook verification is unchanged.
- The server now refuses a field it does not define in a body of `POST /execute`, `/execute/batch` or `/execute/verify-determinism` with `APIError` (400) naming it, unless the request asks `lenient=1`. Every body the SDK builds, the signed text of a version 2 request included, holds only fields the server defines.
- `pending_signoffs(events)` leaves out a run whose deletion is in the events given: a `run.deleted` event for its `run_id`, at any place, removes it from the list. A `run.deleted` entry that names no run raises `VerdifaxError`, as a `run.sealed` one does.
- The user agent is `verdifax-python/1.14.0`.

## 1.13.0

Sign-off read as the verifier reads it, and the sign-off history's head statement.

- `pending_signoffs(events)` reads the decision in force as `verdifax-verify` does: the latest job sign-off on a run governs when there is one, and otherwise the latest record sign-off. A run approved by a sign-off on its whole job is no longer listed, and one whose job was rejected is, even when the step carries its own approval.
- `get_public_signoff` and `get_public_signoff_by_token`: `decision_in_force` names the kind of sign-off in force (`signed_as`), its place (`sequence`) and time (`signed_at`) and, when the job's decision governs, the result's own latest decision (`own_decision`). It is `None` for a step whose job's sign-offs could not be read.
- `get_signoff_history()` ends with the chain's head statement, `verdifax.signoff-head.v1`, anchored on the public log. `verdifax-verify --signoff-history` reports the history complete as of that entry's time, and requires the head when a rule requires a person's sign-off, since v0.31.0.
- The server now refuses a request that gives a query value more than once with `APIError` (400). The SDK gives each value once.
- The user agent is `verdifax-python/1.13.0`.

## 1.12.0

Data-quality declarations, pending sign-offs, public sign-offs, and requests read strictly.

- `policy_context` takes `data_quality`: where the data came from (`source`), the time it describes (`as_of`, read as strictly as the server reads it) and the checks you ran on it (`checks`, each a `name` and a `result` of `pass`, `fail` or `warn`). It is sealed with the other policy values, and a policy's `data_quality` condition can require and test it. Verdifax judges none of it. The SDK checks it before sending, with the shared data-quality vector every SDK and the server test.
- `pending_signoffs(events)` lists, in feed order, the runs whose allowing rule requires a person's sign-off and on which no approval is in force. It makes no request.
- `get_public_signoff(run_id)` and `get_public_signoff_by_token(token)` read the sign-off a published run's audit report prints, and for a step of a job, the job's decision in force. No API key needed.
- `download_audit_pdf` and `download_public_audit_pdf` take `fallback`. The server now refuses a report format it does not know with `APIError` (400); `fallback="comprehensive"` asks for the comprehensive report instead.
- `list_runs`, `search_runs`, `list_account_runs` and `list_attestations` take `lenient`. The server now refuses a value it cannot read, such as a date in `search_runs`, with `APIError` (400); `lenient=True` asks it to ignore or replace the value instead.
- The user agent is `verdifax-python/1.12.0`.

## 1.11.0

Interrupted sign-offs and policy changes, exact records, and time limits.

- The signal feed carries a new kind, `chain.interrupted`: a sign-off or policy change whose public-log entry was never confirmed has its place closed by a sealed, anchored record naming the entry it would have made. `verdifax-verify --signals`, `--signoff-history` and `--policy-history` accept a skipped place through one since v0.29.0, and the sign-off and policy histories may hold interrupted records in place.
- Tests prove that a number above 2^53 in a sign-off, a policy change or a feed event comes back with every digit, from the sync and async clients.
- Every CI job has its own time limit.

## 1.10.0

Successful runs in the feed, restore gaps, a required AI review, reports that print the AI's answer, and the account's time zone.

- The signal feed carries two new kinds: `run.sealed`, a successful run's record naming the run and the exact record it sealed, and `chain.gap`, a restore gap that names the places a chain skips after a restore from backup. `verdifax-verify --signals` reads both since v0.28.0, and the sign-off and policy histories may hold restore gaps in place.
- `test_policy` and `test_account_policy` take `ai_output_declared=True` to test a policy whose `ai_review` sets `"required": true`: the server refuses, with reason `ai_review_required`, a step under the requirement that declares no AI output.
- `download_audit_pdf(run_id, format, ai_output_text=...)` sends the AI's exact answer, and the report prints it on its first page, marked as supplied, only when its SHA-256 is the hash the record seals; other text raises `APIError` (422). `download_public_audit_pdf(token, format, ai_output_text=None)` reads a published record's audit PDF with no key. Both exist on the async client.
- `set_account_time_zone(time_zone)` (owner key) sets the second time zone the account's audit PDFs show beside UTC: an IANA zone, `"none"` for UTC alone, or `""` for the server region's zone.

## 1.9.0

The AI review says what it found, and the trace that proves it comes back to you.

- When an account's AI review runs on a step's AI output, the record seals what it found: the review setup (prompt and model), the SHA-256 of the trace it checked, the checker, what the account policy chose a contradiction finding does (`halt` or `record`), the outcome (`clean`, `halted` or `recorded`) and the finding (two trace nodes and the opposing terms). Verdifax returns the trace once and does not store it; keep it to re-run the check with `verdifax-verify --aivp-trace` (or `--aivp-traces` for a job), since v0.27.0.
- `AttestationReceipt.aivp_trace_text` and each batch row's `aivp_trace_text` hold the trace of a released run; `APIError.aivp_trace_text` holds it for a run the review halted. `manifest.aivp_review` (`AivpReview`, `AivpFinding`) is the sealed review.

## 1.8.0

A publication says who decided.

- A run publication is now `verdifax.run-publication.v2` and seals who decided: `owner`, the account's owner key, or `verdifax_admin`, a Verdifax admin key, which can withdraw any public record and publish only records it made itself. Every change to a record's public state, Verdifax's included, is now sealed in the feed of the record's account. The publication dict carries it as `decided_by`. Publications sealed before v2 are v1, carry no `decided_by`, and were the owner's. `verdifax-verify --signals` reads v2 since v0.26.0.

## 1.7.0

A published stopped run is served as its sealed receipt.

- `publish_run` and `unpublish_run` return `public_receipt_url`, the address of a stopped run's receipt while it is public, `/public/runs/{token}/receipt.json`; a stopped run has no bundle address, so `public_bundle_url` is absent for it. `verdifax-verify` checks the receipt address as it checks a saved receipt.
- `get_public_receipt_by_token(token)`, sync and async, reads a published stopped run's sealed receipt from `GET /public/runs/{token}/receipt.json`, as the exact text the server sent, with no key.

## 1.6.1

The same code as 1.6.0, which was tagged but never published: its release job stopped at the formatting check on two test files. This release formats them and publishes.

## 1.6.0

The account owner publishes the account's records.

Added, on `VerdifaxClient` and as coroutines on `AsyncVerdifaxClient`:

- `publish_run(run_id)`: `POST /account/runs/{id}/publish` makes a record made by any key of the account public on its random link, the same link a later publish restores. Needs the owner key. The decision is sealed as a run publication (`verdifax.run-publication.v1`) naming the run, its record hash, its job and step and the time, with its place in the account's signal feed, and the feed carries it as a `run.published` event. Idempotent: a record already public is answered as it is, with `publication` `None`. The service's admin key cannot publish another key's record.
- `unpublish_run(run_id)`: `POST /account/runs/{id}/unpublish` withdraws the record and keeps its link; a `run.unpublished` event.
- Signal kinds `run.published` and `run.unpublished` in `SIGNAL_KINDS`; `verdifax-verify --signals` reads them since v0.24.0.

## 1.5.0

The signal feed. The feed lists every control signal Verdifax recorded for the account, in order, each with its sealed entry: a run refused, halted or failed, a policy changed, a sign-off recorded, an approver key registered or revoked, and a key created or revoked. The feed cannot show a signal Verdifax never recorded.

Added, on `VerdifaxClient` and as coroutines on `AsyncVerdifaxClient`:

- `get_signals(after=0, limit=None, wait=0, as_owner=False)`: one page of the feed from `GET /signals` for a feed key, or `GET /account/signals` for the owner key with `as_owner=True`. `after` is the last sequence read, `limit` is 1 to 500 and `wait` is 0 to 25 seconds; anything else raises `ValidationError` before sending. The HTTP timeout of this call is at least `wait` plus 30 seconds, whatever the client's own timeout.
- `follow_signals(after=0, wait=25, as_owner=False)`: follows the feed page after page from `next_after`, so it never skips or repeats an event, and waits on the server when there is nothing new. It is a generator on `VerdifaxClient` and an async generator on `AsyncVerdifaxClient`. A failed page is retried with the client's normal retry policy, and an error it raises carries `last_sequence`, the last sequence read, so the caller can go on from the same place.
- `create_feed_key(name, expires_at=None)` and `revoke_feed_key(id)`: `POST /account/feed-keys` and `DELETE /account/feed-keys/{id}`, for the owner key. Feed keys read the feed and nothing else.
- `create_webhook(url, types=None)`, `list_webhooks()`, `delete_webhook(id)` and `list_webhook_deliveries(id, limit=None)`: the account's webhooks and their delivery logs, for the owner key. The url must start `https://` and each type must be one of the nine signal kinds, at most once; with no types a webhook takes every kind. The server checks the address too. A webhook delivery is a copy of one event: the pull feed and the public log are the record.
- `get_failure_receipt(run_id)`: `GET /runs/{id}/failure-receipt`, the sealed failure receipt of a run that failed with a server error.
- `verify_webhook(headers, body, secret, tolerance_seconds=300, now=None)`, which checks a webhook delivery under the Standard Webhooks scheme and returns its CloudEvent, and `signal_event_hash(kind, entry_hash, account, sequence, previous_signal_hash)`, which recomputes an event's hash. Neither makes a request. `verify_webhook` compares signatures in constant time, refuses a timestamp more than the tolerance from now in either direction, and raises `WebhookVerificationError` naming the check that failed. It never logs the secret.
- `SIGNAL_KINDS`, the nine signal kinds, and `WebhookVerificationError`.

Save a page of the feed with `json.dump`; `verdifax-verify --signals` checks a saved feed.

## 1.4.0

Customer sign-off on results. An approver signs a decision, approve or reject, on one exact result with an approver key the account's owner registered, and Verdifax logs it on the public log.

Added, on `VerdifaxClient` and as coroutines on `AsyncVerdifaxClient`:

- `register_approver(name, approver_key)`: `POST /account/approvers`, for the owner key. The proof is computed on this machine from the approver's private key, or taken from `approver_key_proof`, which the approver can run on their own machine; a ready-made proof is verified on this machine and refused before sending if it does not verify. Only the public key, the name and the proof are sent.
- `list_approvers()` and `revoke_approver(approver_id)`: `GET /account/approvers` and `DELETE /account/approvers/{id}`.
- `sign_off(target, decision, approver_key, note=None, as_owner=False)`: reads `GET /signoffs/newest`, hashes the note, signs on this machine and submits with `POST /signoffs`. With `as_owner=True` it uses `GET /account/signoffs/newest` and `POST /account/signoffs`. It raises `ValidationError` for a bad target, decision, note, approver key or `as_owner` before sending anything, and for an approver key that is the client's own `signing_key`. The note's text is never sent, only its SHA-256. An empty note is refused; with no note, the body carries no `note_hash`.
- `get_signoffs(run_id, as_owner=False)`: `GET /runs/{id}/signoffs`, or `GET /account/runs/{id}/signoffs` for the owner key.
- `get_newest_signoff(as_owner=False)`: `GET /signoffs/newest`, or `GET /account/signoffs/newest`.
- `get_signoff_history()`: `GET /account/signoffs/history`.
- `signoff_preimage(...)` and `approver_key_proof(private_key)`, which make no request, and the `SignOffTarget` model.

Changed:

- `RunsExport` and `AccountRunsExport` carry `signoffs`, the account's sign-offs, which an owner key's `export_account_runs` now receives.

An approver key is registered by the account's owner, and it is never a request key in the same account. A sign-off shows that the holder of a registered approver key signed that decision on that exact result, and that Verdifax logged it on the public log. It does not show that the review was careful, that the result is right, or who the person is: a key is not an identity. A sign-off gates nothing on its own. A later sign-off on the same result supersedes the earlier one, and nothing is deleted. Verdifax did not review the result.

## 1.3.0

Accounts. An account is a company, and every API key belongs to one account for life. The account's owner key manages the account and cannot run anything.

Added, on `VerdifaxClient` and as coroutines on `AsyncVerdifaxClient`:

- `get_account()`: `GET /account`.
- `create_account_key(name, expires_at=None)`, `list_account_keys()` and `revoke_account_key(key_id)`: the account's member keys.
- `register_account_request_key()` and `clear_account_request_key()`: the owner key's own request key, which signs every change to the account's policy.
- `list_account_runs(limit, offset)`, `export_account_runs(from_, to, job_id)` and `export_account_runs_csv(from_, to, job_id)`: the runs of every key in the account. The JSON export is the new `AccountRunsExport` model, which adds `account_id`, `account_policy_documents` and `account_policy_history`.
- `upload_account_policy`, `list_account_policies`, `get_account_policy`, `test_account_policy`, `get_account_policy_history` and `activate_account_policy`: the account's policy, with the same arguments and answers as the key's policy methods.
- `admin_create_account(name, tier=None, expires_at=None)` and `admin_list_accounts()`.

Changed:

- `admin_create_key` takes an optional `account_id`, which puts a new customer key in an existing account.
- `ExportRow` and `RunSummary` carry `api_key_id`, the key that requested the run, so an account's export can be grouped by key.
- `RunsExport`, the answer of `export_runs`, now keeps `policy_documents` and `policy_history`, which the server already sends and earlier releases dropped, and the key's `account_id`, `account_policy_documents` and `account_policy_history`.
- `activate_account_policy` signs each change with the client's `signing_key` over the account's chain, such as `account-7`, with the same bytes as `activate_policy`. It raises `ValidationError` on a client with no `signing_key`, before sending anything, because the server refuses an unsigned change to an account's policy.

The account number is a label Verdifax assigned, not a verified company identity. An account policy is the customer's own, and Verdifax did not write, review or approve it. Every key in the account must pass the account policy on top of its own, and a run is admitted only when both allow it.
- `DeterminismResultRow.receipt` and `DeterminismDiff.reason`: the server now compares two refused or halted replays by the manifest hashes they sealed, returns each sealed receipt, and says why there is no verdict when neither replay sealed a record.
