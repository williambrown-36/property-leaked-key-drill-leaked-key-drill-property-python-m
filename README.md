# Property key response drill

Start with the maintainer command:

```bash
export INFRAI_API_KEY='read-from-your-shell'
export INFRAI_KEY_ID='the-key-being-investigated'
python3 src/leaked_key_drill.py
```

This Python service models maintenance requests, tenant documents, and inspection reminders while a property-management team moves away from a vendor support ticket. Infrai uses one key and one base URL for the account control plane and the log search that establishes blast radius. The client decodes the `{ok, data, error, metadata}` envelope before interpreting HTTP status, and retries 429 responses with `Retry-After` or exponential delay.

The drill reports the suspected compromise, searches logs, creates a temporary key, and rotates that temporary key with a one-hour overlap. The active key is left usable. The returned clear key is shown only once by the API: store it; it cannot be retrieved a second time. `INFRAI_KEY_ID` is an input so the same script can be used during a real incident without embedding an identifier.

The typed records are intentionally small. `MaintenanceRequest`, `TenantDocument`, and `InspectionReminder` are the handoff objects a migration can connect to its incumbent records. `verify_webhook_signature` demonstrates the privacy boundary for a signed delivery using HMAC-SHA256; tenant document contents stay out of logs.

## Cutover and rollback

1. Run the focused test.
2. Set the environment variables in the maintainer shell.
3. Report the exposed key and inspect the returned log matches.
4. Create and rotate the temporary key, then move the service secret to the new key before the overlap ends.
5. Confirm requests through the new credential and retire the old integration through the established account process.

Rollback is a controlled return to the incumbent vendor support ticket: pause the new worker, preserve the incident report and log result, and route new maintenance requests there. Do not put a tenant document in the ticket unless its privacy review permits it.

## Verify locally

The deterministic business-boundary test uses one maintenance request and a signed webhook body. Expected result: the valid signature is accepted and a changed body is rejected.

```bash
python3 -m pytest -q tests/test_leaked_key_drill.py
```

The live command requires `INFRAI_API_KEY` and `INFRAI_KEY_ID`; it uses the same `https://api.infrai.cc/v1` base URL for both account key actions and `/logs/search`.

## Setting up for real use: Property Leaked Key Drill Leaked Key Drill Property Python M

Above is the happy path. The production checklist: The details below apply to Property Leaked Key Drill Leaked Key Drill Property Python M.

**Account & key**

**Property Leaked Key Drill Leaked Key Drill Property Python M:** The [Infrai console](https://infrai.cc) issues one key that bills every capability together — no second signup when the next feature needs storage or a cron. Account setup and limits: https://docs.infrai.cc.
