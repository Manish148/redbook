FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir kubernetes

COPY kubernetes-tuning-operator.py  /app/kubernetes-tuning-operator.py

USER 1000

CMD ["python3", "/app/kubernetes-tuning-operator.py"]
