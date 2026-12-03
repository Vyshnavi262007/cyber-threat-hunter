# Gemini AI Assistant — setup

1. Get a key: https://aistudio.google.com/apikey
2. Edit `.env` in the project root (created by setup_windows.bat from `.env.example`):
```
GEMINI_API_KEY=your_api_key_here
GEMINI_MODEL=gemini-2.5-flash
```
   The key lives only in the backend. It is never sent to the browser, returned by any API, or logged.
3. `pip install google-genai` (setup_windows.bat does this). Restart the backend.
4. Open **Gemini AI Assistant** in the sidebar, or click **✦ Ask Gemini** (bottom-right) in any of the eight analysis modules.

Without a key the whole dashboard still works; Gemini screens show "Gemini is not configured".

## Safety model
- Supplementary only: cannot create alerts, change ML/agent results, block IPs, isolate devices, disable accounts or run remediation (no such capability exists in the code path).
- Answers are grounded in a read-only data block built from your database for the selected module; missing data is stated as unavailable.
- Credentials are redacted from prompts, stored messages and replies. `GEMINI_REDACT_IPS=1` also replaces IP addresses by tokens before leaving the machine.
- Replies are checked for CVE ids / IPs absent from your data, "confirmed attack" wording and reputation claims; warnings are shown under the answer.
- Conversations are private per user (not even admins can read another user's chat).
- Limits: 4,000 characters per message, `GEMINI_CHAT_MAX_CALLS_PER_MINUTE` per user, `THROTTLE_GEMINI` per IP/user, request timeout `GEMINI_TIMEOUT_SECONDS`.
