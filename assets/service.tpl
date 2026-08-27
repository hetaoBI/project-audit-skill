[Unit]
Description=${SERVICE_NAME} (FastAPI / uvicorn)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${BACKEND_DIR}
Environment=${CONFIG_ENV_VAR}=${CONFIG_FILE}
# uv 装在 ~/.local/bin，systemd 默认 PATH 不含它，必须显式补。
# 注意 %h 在系统级服务里恒等于 /root，所以用部署时解析出的 RUN_USER_HOME。
Environment=PATH=${RUN_USER_HOME}/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/bin/env uv run uvicorn ${APP_MODULE} --host ${UVICORN_HOST} --port ${UVICORN_PORT}
Restart=on-failure
RestartSec=3
KillSignal=SIGINT
TimeoutStopSec=20
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
