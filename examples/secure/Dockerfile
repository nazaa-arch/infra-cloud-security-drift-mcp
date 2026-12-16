FROM python:3.13.7-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
RUN groupadd -g 10001 app && useradd -u 10001 -g app -m app
USER 10001:10001
EXPOSE 8080
CMD ["python", "-m", "http.server", "8080"]
