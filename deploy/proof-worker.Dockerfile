FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends grep coreutils \
 && rm -rf /var/lib/apt/lists/* \
 && test -x /usr/bin/grep \
 && install -d -o 33 -g 33 -m 0770 /run/vulnmart-lab \
 && install -o 33 -g 33 -m 0640 /dev/null /run/vulnmart-lab/.volume-owner \
 && install -d -o 33 -g 33 -m 0555 /opt/vulnmart

COPY --chown=33:33 --chmod=644 deploy/proof_worker.py /opt/vulnmart/proof_worker.py
COPY --chown=33:33 --chmod=644 deploy/shipments.txt /opt/vulnmart/shipments.txt

USER 33:33
WORKDIR /
CMD ["python3", "-I", "-B", "/opt/vulnmart/proof_worker.py"]
