#!/usr/bin/env bash
# Inert inputs for Compose rendering and controller transcript tests only.
# Broker startup and credential lifecycle tests generate real disposable keys.
nats_render_env=(
  NATS_CERTS_DIR=/fixture/nats
  NATS_CONTROL_PLANE_NKEY_PUBLIC=fixture-cp-public
  NATS_MEDIA_PLANE_NKEY_PUBLIC=fixture-media-public
  NATS_OPS_AGENT_NKEY_PUBLIC=fixture-ops-public
  NATS_CONTROL_PLANE_NKEY_SEED=fixture-cp-seed
  NATS_MEDIA_PLANE_NKEY_SEED=fixture-media-seed
  NATS_OPS_AGENT_NKEY_SEED=fixture-ops-seed
  BUS_MAC_KEYRING=fixture-keyring
)
