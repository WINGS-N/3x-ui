package service

import "testing"

// Клиент, скопированный пачкой из другого inbound, приходит без своей ссылки VK.
// Источник правды тогда - ссылки на самом inbound, и валидация обязана его
// принять, а не отбить всю копию
func TestVKTurnProxyBulkCopiedClientTakesTheInboundLinks(t *testing.T) {
	service := &InboundService{}

	tests := []struct {
		name     string
		settings *VKTurnProxySettings
		wantErr  bool
	}{
		{
			name:     "inbound carries a single link",
			settings: &VKTurnProxySettings{Link: "https://vk.com/call/join/abc"},
		},
		{
			name:     "inbound carries a link list",
			settings: &VKTurnProxySettings{Links: []string{"https://vk.com/call/join/abc"}},
		},
		{
			name:     "inbound carries nothing",
			settings: &VKTurnProxySettings{},
			wantErr:  true,
		},
		{
			name:     "inbound links are blank",
			settings: &VKTurnProxySettings{Link: "   ", Links: []string{"", "  "}},
			wantErr:  true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := VKTurnProxyClient{
				ID:            "copied",
				Email:         "copied@example.com",
				PeerPublicKey: "copied-pub",
			}
			err := service.validateVKTurnProxyClient(&client, test.settings)
			if test.wantErr {
				if err == nil {
					t.Fatal("a client with no link and an inbound with no link was accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("bulk-copied client rejected: %v", err)
			}
			if client.Link != "" || client.Links != nil {
				t.Fatalf("per-client override was invented: link=%q links=%v", client.Link, client.Links)
			}
		})
	}
}

// Своя ссылка у клиента остаётся за ним: bulk-копия не должна молча затирать
// явный per-client override дефолтом inbound
func TestVKTurnProxyClientLinkOverridesTheInbound(t *testing.T) {
	service := &InboundService{}
	settings := &VKTurnProxySettings{Link: "https://vk.com/call/join/inbound"}
	client := VKTurnProxyClient{
		ID:            "own",
		Email:         "own@example.com",
		Link:          "https://vk.com/call/join/own",
		PeerPublicKey: "own-pub",
	}

	if err := service.validateVKTurnProxyClient(&client, settings); err != nil {
		t.Fatalf("client with its own link rejected: %v", err)
	}
	if client.Link != "https://vk.com/call/join/own" {
		t.Fatalf("per-client link lost: %q", client.Link)
	}
}
