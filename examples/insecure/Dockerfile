FROM python:latest
ENV API_KEY=hardcoded-super-secret-value
ADD https://example.com/install.sh /tmp/install.sh
RUN curl -fsSL https://example.com/bootstrap.sh | sh
EXPOSE 22
CMD ["python", "app.py"]
