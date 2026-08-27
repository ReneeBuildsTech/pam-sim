FROM python:3.12-slim

WORKDIR /app
COPY k8s/rotation-cronjob/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scripts/rotate_password.py .

# No sudo/chpasswd in this image on purpose — PAM_SIM_TARGET=k8s (set in
# k8s/rotation-cronjob/cronjob.yaml) skips the OS-mutation path in
# rotate_password.py entirely, so there's nothing here that would need it.
RUN useradd -r -u 1000 rotator
USER rotator

ENTRYPOINT ["python3", "rotate_password.py"]
