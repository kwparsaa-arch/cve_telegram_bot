# CVE Telegram Bot

Sends newly published CVEs to Telegram with a Persian description.

Created by **kw parsa**

## Install (Linux server, Python 3.9+)

```bash
git clone <REPO_URL> cve-telegram-bot
cd cve-telegram-bot
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Create a `.env` file:

```ini
BOT_TOKEN=your_bot_token
CHAT_ID=@your_channel
NVD_API_KEY=
MIN_CVSS=7.0
INTERVAL_MINUTES=15
KEYWORDS=
SEND_UNSCORED=0
```

Test it with `.venv/bin/python cve_bot.py`.

## Run as a service

Create `/etc/systemd/system/cve-bot.service` (adjust the path and user):

```ini
[Unit]
Description=CVE Telegram Bot
After=network-online.target
Wants=network-online.target

[Service]
User=ubuntu
WorkingDirectory=/home/ubuntu/cve-telegram-bot
ExecStart=/home/ubuntu/cve-telegram-bot/.venv/bin/python cve_bot.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cve-bot
journalctl -u cve-bot -f
```

This product uses the NVD API but is not endorsed or certified by the NVD.
