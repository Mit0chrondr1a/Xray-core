package router

import (
	"context"
	"maps"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_dns "github.com/xtls/xray-core/features/routing/dns"
)

type routerSnapshot struct {
	rules     []*Rule
	balancers map[string]*Balancer
}

var emptyRouterSnapshot = &routerSnapshot{}

// Router is an implementation of routing.Router.
type Router struct {
	domainStrategy Config_DomainStrategy
	snapshot       atomic.Pointer[routerSnapshot]
	script         *scriptEngine
	dns            dns.Client

	ctx        context.Context
	ohm        outbound.Manager
	dispatcher routing.Dispatcher
	mu         sync.Mutex
	closed     bool
}

func (r *Router) loadSnapshot() *routerSnapshot {
	if snap := r.snapshot.Load(); snap != nil {
		return snap
	}
	return emptyRouterSnapshot
}

// Route is an implementation of routing.Route.
type Route struct {
	routing.Context
	outboundGroupTags []string
	outboundTag       string
	ruleTag           string
}

// Init initializes the Router.
func (r *Router) Init(ctx context.Context, config *Config, d dns.Client, ohm outbound.Manager, dispatcher routing.Dispatcher) error {
	r.domainStrategy = config.DomainStrategy
	r.dns = d
	r.ctx = ctx
	r.ohm = ohm
	r.dispatcher = dispatcher

	if config.Script != "" {
		script, err := newScriptEngine(config.Script)
		if err != nil {
			return errors.New("failed to prepare routing script").Base(err)
		}
		r.script = script
	}

	r.snapshot.Store(&routerSnapshot{balancers: make(map[string]*Balancer)})
	return r.ReloadRules(config, false)
}

// PickRoute implements routing.Router.
func (r *Router) PickRoute(ctx routing.Context) (routing.Route, error) {
	if r.script != nil {
		return r.script.pickRoute(ctx)
	}

	originalCtx := ctx
	rule, ctx, err := r.pickRouteInternal(ctx)
	if err != nil {
		return nil, err
	}
	tag, err := rule.GetTag()
	if err != nil {
		return nil, err
	}
	if rule.Webhook != nil {
		rule.Webhook.Fire(originalCtx, tag)
	}
	return &Route{Context: ctx, outboundTag: tag, ruleTag: rule.RuleTag}, nil
}

// AddRule implements routing.Router.
func (r *Router) AddRule(config *serial.TypedMessage, shouldAppend bool) error {
	inst, err := config.GetInstance()
	if err != nil {
		return err
	}
	if c, ok := inst.(*Config); ok {
		return r.ReloadRules(c, shouldAppend)
	}
	return errors.New("AddRule: config type error")
}

func (r *Router) ReloadRules(config *Config, shouldAppend bool) error {
	var oldToClose []*Rule
	var failedToClose []*Rule

	err := func() error {
		r.mu.Lock()
		defer r.mu.Unlock()

		if r.closed {
			return errors.New("router is closed")
		}

		oldSnap := r.loadSnapshot()
		oldRules := oldSnap.rules
		oldBalancers := oldSnap.balancers

		var newRules []*Rule
		newBalancers := make(map[string]*Balancer)
		addedBalancers := make([]*Balancer, 0, len(config.BalancingRule))
		addedRules := make([]*Rule, 0, len(config.Rule))
		existTags := make(map[string]bool, len(oldRules)+len(config.Rule))
		if shouldAppend {
			newRules = append(newRules, oldRules...)
			maps.Copy(newBalancers, oldBalancers)
			for _, rule := range oldRules {
				existTags[rule.RuleTag] = true
			}
		}

		cleanup := true
		defer func() {
			if cleanup {
				failedToClose = addedRules
			}
		}()

		for _, rule := range config.BalancingRule {
			if _, found := newBalancers[rule.Tag]; found {
				return errors.New("duplicate balancer tag")
			}
			balancer, err := rule.Build(r.ohm, r.dispatcher)
			if err != nil {
				return err
			}
			newBalancers[rule.Tag] = balancer
			addedBalancers = append(addedBalancers, balancer)
		}

		for _, rule := range config.Rule {
			cond, err := rule.BuildCondition()
			if err != nil {
				return err
			}
			rr := &Rule{
				Condition:   cond,
				Tag:         rule.GetTag(),
				RuleTag:     rule.GetRuleTag(),
				hasTargetIP: len(rule.Ip) > 0,
			}
			if rr.RuleTag != "" && existTags[rr.RuleTag] {
				return errors.New("duplicate ruleTag ", rr.RuleTag)
			}
			existTags[rr.RuleTag] = true
			if wh := rule.GetWebhook(); wh != nil {
				notifier, err := NewWebhookNotifier(wh)
				if err != nil {
					return err
				}
				rr.Webhook = notifier
			}
			if btag := rule.GetBalancingTag(); len(btag) > 0 {
				brule, found := newBalancers[btag]
				if !found {
					return errors.New("balancer ", btag, " not found")
				}
				rr.Balancer = brule
			}
			newRules = append(newRules, rr)
			addedRules = append(addedRules, rr)
		}

		for _, balancer := range addedBalancers {
			if err := balancer.InjectContext(r.ctx); err != nil {
				return err
			}
		}

		cleanup = false
		r.snapshot.Store(&routerSnapshot{
			rules:     newRules,
			balancers: newBalancers,
		})
		if !shouldAppend {
			oldToClose = oldRules
		}
		return nil
	}()
	if len(failedToClose) > 0 {
		closeWebhooks(failedToClose)
	}
	if err != nil {
		return err
	}
	if len(oldToClose) > 0 {
		closeWebhooks(oldToClose)
	}
	return nil
}

// RemoveRule implements routing.Router.
func (r *Router) RemoveRule(tag string) error {
	if tag == "" {
		return errors.New("empty tag name!")
	}

	r.mu.Lock()
	oldSnap := r.loadSnapshot()
	oldRules := oldSnap.rules
	newRules := make([]*Rule, 0, len(oldRules))
	var removed []*Rule
	for _, rule := range oldRules {
		if rule.RuleTag != tag {
			newRules = append(newRules, rule)
		} else {
			removed = append(removed, rule)
		}
	}
	r.snapshot.Store(&routerSnapshot{
		rules:     newRules,
		balancers: oldSnap.balancers,
	})
	r.mu.Unlock()
	if len(removed) > 0 {
		closeWebhooks(removed)
	}
	return nil
}

// ListRule implements routing.Router
func (r *Router) ListRule() []routing.Route {
	rules := r.loadSnapshot().rules
	ruleList := make([]routing.Route, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, &Route{
			outboundTag: rule.Tag,
			ruleTag:     rule.RuleTag,
		})
	}
	return ruleList
}

func (r *Router) pickRouteInternal(ctx routing.Context) (*Rule, routing.Context, error) {
	// SkipDNSResolve is set from DNS module.
	// the DOH remote server maybe a domain name,
	// this prevents cycle resolving dead loop
	skipDNSResolve := ctx.GetSkipDNSResolve()

	if r.domainStrategy == Config_IpOnDemand && !skipDNSResolve {
		ctx = routing_dns.ContextWithDNSClient(ctx, r.dns)
	}

	rules := r.loadSnapshot().rules

	for _, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	if r.domainStrategy != Config_IpIfNonMatch || len(ctx.GetTargetDomain()) == 0 || skipDNSResolve {
		return nil, ctx, common.ErrNoClue
	}

	ctx = routing_dns.ContextWithDNSClient(ctx, r.dns)

	for _, rule := range rules {
		if !rule.hasTargetIP {
			continue
		}
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	return nil, ctx, common.ErrNoClue
}

// Start implements common.Runnable.
func (r *Router) Start() error {
	if r.script != nil {
		if err := r.script.start(r); err != nil {
			return errors.New("failed to initialize routing script").Base(err)
		}
	}
	return nil
}

// closeWebhooks closes all webhook notifiers in the given rule set.
func closeWebhooks(rules []*Rule) {
	for _, rule := range rules {
		if rule.Webhook != nil {
			rule.Webhook.Close()
		}
	}
}

// Close implements common.Closable.
func (r *Router) Close() error {
	if r.script != nil {
		r.script.close()
	}
	r.mu.Lock()
	r.closed = true
	oldSnap := r.loadSnapshot()
	r.snapshot.Store(emptyRouterSnapshot)
	r.mu.Unlock()
	closeWebhooks(oldSnap.rules)
	return nil
}

// Type implements common.HasType.
func (*Router) Type() interface{} {
	return routing.RouterType()
}

// GetOutboundGroupTags implements routing.Route.
func (r *Route) GetOutboundGroupTags() []string {
	return r.outboundGroupTags
}

// GetOutboundTag implements routing.Route.
func (r *Route) GetOutboundTag() string {
	return r.outboundTag
}

func (r *Route) GetRuleTag() string {
	return r.ruleTag
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		r := new(Router)
		if err := core.RequireFeatures(ctx, func(d dns.Client, ohm outbound.Manager, dispatcher routing.Dispatcher) error {
			return r.Init(ctx, config.(*Config), d, ohm, dispatcher)
		}); err != nil {
			return nil, err
		}
		return r, nil
	}))
}
