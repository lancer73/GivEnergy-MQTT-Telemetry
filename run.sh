#!/usr/bin/with-contenv bashio
# shellcheck shell=bash
#
# Startup for the GivEnergy MQTT Telemetry add-on.
# If the user left MQTT fields blank and the Mosquitto add-on / MQTT service is
# available, auto-fill host/port/credentials from Home Assistant's MQTT service.

set -e

# Pull user options
export GE_MQTT_HOST="$(bashio::config 'mqtt_host')"
export GE_MQTT_PORT="$(bashio::config 'mqtt_port')"
export GE_MQTT_USERNAME="$(bashio::config 'mqtt_username')"
export GE_MQTT_PASSWORD="$(bashio::config 'mqtt_password')"
export GE_MQTT_TLS="$(bashio::config 'mqtt_tls')"
export GE_MQTT_TLS_INSECURE="$(bashio::config 'mqtt_tls_insecure')"
export GE_LISTEN_PORT="$(bashio::config 'listen_port')"
export GE_HEARTBEAT="$(bashio::config 'heartbeat')"
export GE_DISCOVERY_PREFIX="$(bashio::config 'discovery_prefix')"
export GE_BASE_TOPIC="$(bashio::config 'base_topic')"
export GE_DEVICE_PREFIX="$(bashio::config 'device_prefix')"
export GE_PUBLISH_INTERVAL="$(bashio::config 'publish_interval')"
export GE_LOG_LEVEL="$(bashio::config 'log_level')"

# If MQTT service is available and the user didn't override host, use the service.
if bashio::services.available "mqtt"; then
    if [ -z "${GE_MQTT_HOST}" ] || [ "${GE_MQTT_HOST}" = "core-mosquitto" ]; then
        export GE_MQTT_HOST="$(bashio::services mqtt 'host')"
        export GE_MQTT_PORT="$(bashio::services mqtt 'port')"
        if [ -z "${GE_MQTT_USERNAME}" ]; then
            export GE_MQTT_USERNAME="$(bashio::services mqtt 'username')"
            export GE_MQTT_PASSWORD="$(bashio::services mqtt 'password')"
        fi
        bashio::log.info "Using Home Assistant MQTT service at ${GE_MQTT_HOST}:${GE_MQTT_PORT}"
    fi
fi

bashio::log.info "Starting GivEnergy MQTT bridge (read-only) on port ${GE_LISTEN_PORT}"
exec python3 /app/ge_mqtt_bridge.py
