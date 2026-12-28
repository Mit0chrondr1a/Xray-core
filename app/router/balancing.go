package router

import (
	"context"
	sync "sync"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/outbound"
)

type BalancingStrategy interface {
	PickOutbound([]string) string
}

type BalancingPrincipleTarget interface {
	GetPrincipleTarget([]string) []string
}

type RoundRobinStrategy struct {
	FallbackTag string

	ctx         context.Context
	observatory extension.Observatory
	mu          sync.Mutex
	index       int
}

func (s *RoundRobinStrategy) InjectContext(ctx context.Context) error {
	s.ctx = ctx
	if len(s.FallbackTag) > 0 {
		return core.RequireFeatures(s.ctx, func(observatory extension.Observatory) error {
			s.observatory = observatory
			return nil
		})
	}
	return nil
}

func (s *RoundRobinStrategy) GetPrincipleTarget(strings []string) []string {
	return strings
}

func filterAliveCandidates(obs extension.Observatory, ctx context.Context, candidates []string) []string {
	if obs == nil {
		return candidates
	}
	observeReport, err := obs.GetObservation(ctx)
	if err != nil {
		return candidates
	}
	result, ok := observeReport.(*observatory.ObservationResult)
	if !ok {
		return candidates
	}
	status := result.Status
	aliveTags := make([]string, 0, len(candidates))
	if len(status) <= 16 {
		for _, candidate := range candidates {
			alive := true
			for _, outboundStatus := range status {
				if outboundStatus.OutboundTag == candidate {
					alive = outboundStatus.Alive
					break
				}
			}
			if alive {
				aliveTags = append(aliveTags, candidate)
			}
		}
		return aliveTags
	}
	statusMap := make(map[string]*observatory.OutboundStatus, len(status))
	for _, outboundStatus := range status {
		statusMap[outboundStatus.OutboundTag] = outboundStatus
	}
	for _, candidate := range candidates {
		if outboundStatus, found := statusMap[candidate]; !found || outboundStatus.Alive {
			aliveTags = append(aliveTags, candidate)
		}
	}
	return aliveTags
}

func (s *RoundRobinStrategy) PickOutbound(tags []string) string {
	tags = filterAliveCandidates(s.observatory, s.ctx, tags)

	n := len(tags)
	if n == 0 {
		// goes to fallbackTag
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tag := tags[s.index%n]
	s.index = (s.index + 1) % n
	return tag
}

type Balancer struct {
	selectors   []string
	strategy    BalancingStrategy
	ohm         outbound.Manager
	fallbackTag string

	override override
}

// PickOutbound picks the tag of a outbound
func (b *Balancer) PickOutbound() (string, error) {
	candidates, err := b.SelectOutbounds()
	if err != nil {
		if b.fallbackTag != "" {
			errors.LogInfo(context.Background(), "fallback to [", b.fallbackTag, "], due to error: ", err)
			return b.fallbackTag, nil
		}
		return "", err
	}
	var tag string
	if o := b.override.Get(); o != "" {
		tag = o
	} else {
		tag = b.strategy.PickOutbound(candidates)
	}
	if tag == "" {
		if b.fallbackTag != "" {
			errors.LogInfo(context.Background(), "fallback to [", b.fallbackTag, "], due to empty tag returned")
			return b.fallbackTag, nil
		}
		// will use default handler
		return "", errors.New("balancing strategy returns empty tag")
	}
	return tag, nil
}

func (b *Balancer) InjectContext(ctx context.Context) error {
	if contextReceiver, ok := b.strategy.(extension.ContextReceiver); ok {
		return contextReceiver.InjectContext(ctx)
	}
	return nil
}

// SelectOutbounds select outbounds with selectors of the Balancer
func (b *Balancer) SelectOutbounds() ([]string, error) {
	hs, ok := b.ohm.(outbound.HandlerSelector)
	if !ok {
		return nil, errors.New("outbound.Manager is not a HandlerSelector")
	}
	tags := hs.Select(b.selectors)
	return tags, nil
}

// GetPrincipleTarget implements routing.BalancerPrincipleTarget
func (r *Router) GetPrincipleTarget(tag string) ([]string, error) {
	if b, ok := r.loadSnapshot().balancers[tag]; ok {
		if s, ok := b.strategy.(BalancingPrincipleTarget); ok {
			candidates, err := b.SelectOutbounds()
			if err != nil {
				return nil, errors.New("unable to select outbounds").Base(err)
			}
			return s.GetPrincipleTarget(candidates), nil
		}
		return nil, errors.New("unsupported GetPrincipleTarget")
	}
	return nil, errors.New("cannot find tag")
}

// SetOverrideTarget implements routing.BalancerOverrider
func (r *Router) SetOverrideTarget(tag, target string) error {
	if b, ok := r.loadSnapshot().balancers[tag]; ok {
		b.override.Put(target)
		return nil
	}
	return errors.New("cannot find tag")
}

// GetOverrideTarget implements routing.BalancerOverrider
func (r *Router) GetOverrideTarget(tag string) (string, error) {
	if b, ok := r.loadSnapshot().balancers[tag]; ok {
		return b.override.Get(), nil
	}
	return "", errors.New("cannot find tag")
}
