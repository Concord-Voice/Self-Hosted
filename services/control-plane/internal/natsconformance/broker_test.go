package natsconformance

import (
	"bytes"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
	"github.com/nats-io/nats.go"
)

const conformanceTimeout = 2 * time.Second

func TestShippedBrokerPermitsCurrentServiceFlows(t *testing.T) {
	url, fixture := natstest.StartBroker(t)
	controlPlane := natstest.SDK(t, url, fixture, natstest.ServiceControlPlane)
	mediaPlane := natstest.SDK(t, url, fixture, natstest.ServiceMediaPlane)
	opsAgent := natstest.SDK(t, url, fixture, natstest.ServiceOpsAgent)

	t.Run("media lifecycle reaches control plane", func(t *testing.T) {
		subscription, err := controlPlane.SubscribeSync("voice.joined")
		if err != nil {
			t.Fatalf("subscribe as control plane: %v", err)
		}
		t.Cleanup(func() { _ = subscription.Unsubscribe() })
		if err := controlPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("activate control-plane subscription: %v", err)
		}
		want := []byte(`{"event":"joined"}`)
		if err := mediaPlane.Publish("voice.joined", want); err != nil {
			t.Fatalf("publish lifecycle as media plane: %v", err)
		}
		if err := mediaPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("flush lifecycle as media plane: %v", err)
		}
		message, err := subscription.NextMsg(conformanceTimeout)
		if err != nil {
			t.Fatalf("receive media lifecycle at control plane: %v", err)
		}
		if !bytes.Equal(message.Data, want) {
			t.Fatalf("lifecycle payload = %q, want %q", message.Data, want)
		}
	})

	t.Run("control-plane entitlement fanout reaches media plane", func(t *testing.T) {
		subscription, err := mediaPlane.SubscribeSync("entitlements.tier_changed")
		if err != nil {
			t.Fatalf("subscribe as media plane: %v", err)
		}
		t.Cleanup(func() { _ = subscription.Unsubscribe() })
		if err := mediaPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("activate media-plane subscription: %v", err)
		}
		if err := controlPlane.Publish("entitlements.tier_changed", []byte(`{"tier":"voice"}`)); err != nil {
			t.Fatalf("publish entitlement as control plane: %v", err)
		}
		if err := controlPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("flush entitlement as control plane: %v", err)
		}
		if _, err := subscription.NextMsg(conformanceTimeout); err != nil {
			t.Fatalf("receive entitlement at media plane: %v", err)
		}
	})

	t.Run("media-plane can reply only to control-plane request", func(t *testing.T) {
		subscription, err := mediaPlane.Subscribe("voice.enforce.session.test", func(message *nats.Msg) {
			_ = message.Respond([]byte(`{"ok":true}`))
		})
		if err != nil {
			t.Fatalf("subscribe media-plane request handler: %v", err)
		}
		t.Cleanup(func() { _ = subscription.Unsubscribe() })
		if err := mediaPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("activate media-plane request handler: %v", err)
		}
		message, err := controlPlane.Request("voice.enforce.session.test", []byte(`{}`), conformanceTimeout)
		if err != nil {
			t.Fatalf("request media-plane enforcement handler: %v", err)
		}
		if string(message.Data) != `{"ok":true}` {
			t.Fatalf("request reply = %q", message.Data)
		}
	})

	t.Run("ops host metrics reach control plane", func(t *testing.T) {
		subscription, err := controlPlane.SubscribeSync("ops.metrics.host.v1")
		if err != nil {
			t.Fatalf("subscribe to host metrics: %v", err)
		}
		t.Cleanup(func() { _ = subscription.Unsubscribe() })
		if err := controlPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("activate host metrics subscription: %v", err)
		}
		if err := opsAgent.Publish("ops.metrics.host.v1", []byte(`{"cpu":1}`)); err != nil {
			t.Fatalf("publish host metrics: %v", err)
		}
		if err := opsAgent.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("flush host metrics: %v", err)
		}
		if _, err := subscription.NextMsg(conformanceTimeout); err != nil {
			t.Fatalf("receive host metrics: %v", err)
		}
	})

	t.Run("media metrics reach control plane", func(t *testing.T) {
		subscription, err := controlPlane.SubscribeSync("ops.metrics.media.v1")
		if err != nil {
			t.Fatalf("subscribe to media metrics: %v", err)
		}
		t.Cleanup(func() { _ = subscription.Unsubscribe() })
		if err := controlPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("activate media metrics subscription: %v", err)
		}
		if err := mediaPlane.Publish("ops.metrics.media.v1", []byte(`{"rooms":1}`)); err != nil {
			t.Fatalf("publish media metrics: %v", err)
		}
		if err := mediaPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("flush media metrics: %v", err)
		}
		if _, err := subscription.NextMsg(conformanceTimeout); err != nil {
			t.Fatalf("receive media metrics: %v", err)
		}
	})

	t.Run("control-plane entitlement fanout reaches a peer", func(t *testing.T) {
		peer := natstest.SDK(t, url, fixture, natstest.ServiceControlPlane)
		subscription, err := peer.SubscribeSync("entitlements.tier_changed")
		if err != nil {
			t.Fatalf("subscribe peer control plane: %v", err)
		}
		t.Cleanup(func() { _ = subscription.Unsubscribe() })
		if err := peer.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("activate peer entitlement subscription: %v", err)
		}
		if err := controlPlane.Publish("entitlements.tier_changed", []byte(`{"tier":"voice"}`)); err != nil {
			t.Fatalf("publish entitlement as control plane: %v", err)
		}
		if err := controlPlane.FlushTimeout(conformanceTimeout); err != nil {
			t.Fatalf("flush peer entitlement: %v", err)
		}
		if _, err := subscription.NextMsg(conformanceTimeout); err != nil {
			t.Fatalf("receive entitlement at peer control plane: %v", err)
		}
	})
}
