FROM python:3.12-slim
WORKDIR /app
COPY deadman.py console_app.py owner_totp.py countdown.js vault.js vault_store.py mobile_checkin.py inbound_bridge.py mobile-icon-*.png /app/
RUN mkdir /data && chown 65532:65532 /data
USER 65532:65532
ENTRYPOINT ["python", "/app/deadman.py", "--db", "/data/deadman.sqlite3"]
CMD ["status"]
