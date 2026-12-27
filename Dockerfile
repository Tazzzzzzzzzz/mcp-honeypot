FROM python:3.13-slim
WORKDIR /app
COPY mcphoneypot ./mcphoneypot
RUN useradd --uid 10001 --no-create-home honeypot && install -d -o honeypot /data
USER honeypot
VOLUME /data
EXPOSE 8000
CMD ["python", "-m", "mcphoneypot", "serve", "--host", "0.0.0.0", "--data", "/data"]
