FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py service.py security.py message.py phishing.py .
# Import the packaged application during image build, without network or database calls.
RUN python -c "from main import app; assert {'/api/v1/phishing/scan', '/api/v1/integrations/devguard/phishing/scan'} <= app.openapi()['paths'].keys()"
RUN useradd --create-home shield && mkdir -p /var/lib/shield && chown shield:shield /var/lib/shield
ENV DATABASE_URL=sqlite:////var/lib/shield/dev.sqlite3
USER shield
EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000} --no-access-log"]
