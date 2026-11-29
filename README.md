# Aharmonitor (Python)

Same website, dashboard, public status links, Telegram bot and OTP emails as the Cloudflare version,
but it runs as a normal always-on Python process, so checks happen **exactly every minute**.
No pip packages needed (Python 3.9+).

## Deploy on runsite.app
1. Upload this folder (or push it to Git) and create a **web service**.
2. Start command: `python app.py` (or use the included `Dockerfile`). The app listens on `$PORT` (default 8080).
3. Add a **persistent volume** and set `DATA_DIR` to its path, otherwise accounts are lost on redeploy.
4. Set the environment variables from `.env.example` (at least `GMAIL_APP_PASSWORD` and `BOT_TOKEN`).
5. Point your domain (`monitor.aharbot.qzz.io`) at the service.

## Checks
* Open `/health` - it shows `ticks`, `checks_run` and `last_tick_age_s` (should stay under 60).
* Open `/mailtest` once to send a test email to the Gmail account.
* Telegram uses long-polling (no webhook). Starting the app removes the old Cloudflare webhook,
  so run the bot from only one place.

## Run locally
    GMAIL_APP_PASSWORD=... BOT_TOKEN=... python app.py
Without `GMAIL_APP_PASSWORD`, OTP codes are printed in the console instead of emailed.
