# Image de soc-responder (lot 7). Base Python 3.12 « slim » à étiquette fixe ;
# dépendances épinglées ; exécution sans privilèges (utilisateur 10001).
FROM python:3.12.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY responder/ responder/
COPY playbooks/ playbooks/

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin responder
USER 10001

EXPOSE 8443
# HTTPS avec le certificat de l'ICP du laboratoire (montés en lecture seule).
CMD ["uvicorn", "responder.main:app", "--host", "0.0.0.0", "--port", "8443", \
     "--ssl-certfile", "/etc/lab/pki/host-fullchain.crt", "--ssl-keyfile", "/etc/lab/pki/host.key"]
