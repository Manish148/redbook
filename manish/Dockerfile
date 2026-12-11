FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir kubernetes

COPY kubernetes_tuning_operator.py  /app/kubernetes_tuning_operator.py

USER 1000

CMD ["python3", "/app/kubernetes_tuning_operator.py"]
