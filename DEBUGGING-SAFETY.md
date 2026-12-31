# Mobile debugging: know when a privileged maintenance session remains open

**Experimental offline advisory only.** An ordinary application cannot enforce system-wide debugging restrictions merely by using this library.

A legitimate maintenance session can leave debugging enabled or retained trust after the task is finished. An unfamiliar request to enable debugging, share a pairing code, or grant device-management access is cause to stop and independently check who requested it. A malicious application may use deception or misuse granted privileges; this does not show that a normal webpage or app can independently enable debugging.

## Defensive checklist

- Leave debugging disabled unless you deliberately need it for maintenance.
- Verify the intended maintainer and the explicit task yourself. Do not share pairing codes in chats or with unknown software.
- Avoid banking or other sensitive activities while a privileged maintenance session is active.
- When maintenance is finished, use the phone's own settings to disable wireless/USB debugging and remove unneeded paired workstations. Do not disrupt an active, legitimate repair.
- If an unexpected authorized device or session is present, disconnect from the suspicious connection when safe, revoke unneeded trust through the device settings, and seek help from the device vendor or a trusted support provider.
- Keep Android and apps up to date. On managed devices, ask the authorized administrator about supported debugging restrictions. Do not grant device-owner privileges just to install this example.

The function in `debug_warning.py` accepts three **manually supplied**, optional booleans: wireless debugging enabled, USB debugging enabled, and retained paired workstations. It emits `REVIEW_ENABLED`, `REVIEW_RETAINED_TRUST`, `OBSERVED_CLOSED`, or `UNKNOWN`. None represents unknown evidence. Observed closed is not a safety certificate; the input may be stale or incorrect. It does not monitor, intercept, disconnect or revoke anything. It collects no secrets or device identifiers and has no network, Android or shell integration.

Run existing and new tests offline with `python3 -m unittest discover -s tests -v`.

References: [Android device guidance](https://developer.android.com/studio/run/device), [Android managed device restrictions](https://developer.android.com/reference/android/os/UserManager#DISALLOW_DEBUGGING_FEATURES).

Report only sanitized defensive cases. Never include pairing codes, device addresses, live sessions, credentials or attack payloads. The original HTTPS policy core is unchanged.
