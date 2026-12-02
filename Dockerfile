FROM python:3.12-slim
WORKDIR /app
COPY deadman.py /app/deadman.py
RUN mkdir /data && chown 65532:65532 /data
USER 65532:65532
ENTRYPOINT ["python", "/app/deadman.py", "--db", "/data/deadman.sqlite3"]
CMD ["status"]
