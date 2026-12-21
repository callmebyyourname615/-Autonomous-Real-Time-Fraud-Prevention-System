FROM alpine:3.22

RUN addgroup -S -g 10001 observer && adduser -S -D -H -u 10001 -G observer observer
WORKDIR /app
COPY --chown=observer:observer fraud-worker /app/fraud-worker
USER 10001:10001
ENTRYPOINT ["/app/fraud-worker"]
CMD ["-h"]
