// Package iceconfig describes immutable ICE discovery inputs for a gathering generation.
package iceconfig

import (
	"errors"
	"slices"

	"github.com/windshare/windshare/core/networkendpoint"
)

const (
	MaximumURLs     = 8
	MaximumURLBytes = 512
)

var ErrConfiguration = errors.New("invalid ICE connection configuration")

// STUNServer is a UDP discovery endpoint with its default port already applied.
type STUNServer struct {
	Host string
	Port uint16
}

// Connection is a snapshot consumed by one gathering generation.
type Connection struct {
	discovery []STUNServer
}

func NewDirect(discovery []string) (Connection, error) {
	if len(discovery) > MaximumURLs {
		return Connection{}, ErrConfiguration
	}
	var targets [MaximumURLs]networkendpoint.STUNTarget
	for i, raw := range discovery {
		if len(raw) > MaximumURLBytes {
			return Connection{}, ErrConfiguration
		}
		target, err := networkendpoint.ParseSTUNWithDefaultPort(raw)
		if err != nil {
			return Connection{}, ErrConfiguration
		}
		targets[i] = target
	}
	return NewDirectFromTargets(targets[:len(discovery)])
}

// NewDirectFromTargets avoids rebuilding and parsing URIs for each ICE attempt.
func NewDirectFromTargets(targets []networkendpoint.STUNTarget) (Connection, error) {
	if len(targets) > MaximumURLs {
		return Connection{}, ErrConfiguration
	}
	servers := make([]STUNServer, len(targets))
	for i, target := range targets {
		if target.Port() == 0 {
			return Connection{}, ErrConfiguration
		}
		servers[i] = STUNServer{Host: target.Host(), Port: target.Port()}
	}
	return Connection{discovery: servers}, nil
}

func (c Connection) DiscoveryServers() []STUNServer { return slices.Clone(c.discovery) }
