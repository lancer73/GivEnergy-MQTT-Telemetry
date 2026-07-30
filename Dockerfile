# Base image set explicitly. Since Supervisor 2026.04.0 the BUILD_FROM arg is no
# longer provided by default and build.yaml is no longer read, so we pin FROM here.
FROM ghcr.io/home-assistant/base:latest

# Python + paho-mqtt (HA base is Alpine-based; bashio/s6 already present)
RUN apk add --no-cache python3 py3-pip \
    && pip3 install --no-cache-dir --break-system-packages paho-mqtt

WORKDIR /app
COPY ge_monitor.py ge_structured.py ge_mqtt_bridge.py friendly_names.py run.sh /app/
RUN chmod +x /app/run.sh

CMD [ "/app/run.sh" ]
