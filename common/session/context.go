package session

import (
	"context"
	_ "unsafe"

	"github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

//go:linkname IndependentCancelCtx context.newCancelCtx
func IndependentCancelCtx(parent context.Context) context.Context

const (
	inboundSessionKey         ctx.SessionKey = 1
	outboundSessionKey        ctx.SessionKey = 2
	contentSessionKey         ctx.SessionKey = 3
	isReverseMuxKey           ctx.SessionKey = 4  // is reverse mux
	sockoptSessionKey         ctx.SessionKey = 5  // used by dokodemo to only receive sockopt.Mark
	trackedConnectionErrorKey ctx.SessionKey = 6  // used by observer to get outbound error
	dispatcherKey             ctx.SessionKey = 7  // used by ss2022 inbounds to get dispatcher
	timeoutOnlyKey            ctx.SessionKey = 8  // mux context's child contexts to only cancel when its own traffic times out
	allowedNetworkKey         ctx.SessionKey = 9  // muxcool server control incoming request tcp/udp
	fullHandlerKey            ctx.SessionKey = 10 // outbound gets full handler
	mitmAlpn11Key             ctx.SessionKey = 11 // used by TLS dialer
	mitmServerNameKey         ctx.SessionKey = 12 // used by TLS dialer
	visionFlowKey             ctx.SessionKey = 13 // VLESS Vision flow active — skip kTLS-producing Rust paths
	visionSharedParentKey     ctx.SessionKey = 14 // main-compatible Vision lane for shared mux/rvs parents
	visionSignalKey           ctx.SessionKey = 16 // per-flow Vision command signal channel
	visionTimestampsKey       ctx.SessionKey = 17 // per-flow Vision timestamp storage
	flowTimingsKey            ctx.SessionKey = 18 // per-flow latency timing storage
	visionRawWriterProofKey   ctx.SessionKey = 19 // per-flow physical writer commit proof
	streamSettingsKey         ctx.SessionKey = 20 // inbound stream settings (upstream key 13 is taken by visionFlowKey)
)

func ContextWithInbound(ctx context.Context, inbound *Inbound) context.Context {
	return context.WithValue(ctx, inboundSessionKey, inbound)
}

func InboundFromContext(ctx context.Context) *Inbound {
	if inbound, ok := ctx.Value(inboundSessionKey).(*Inbound); ok {
		return inbound
	}
	return nil
}

func ContextWithOutbounds(ctx context.Context, outbounds []*Outbound) context.Context {
	return context.WithValue(ctx, outboundSessionKey, outbounds)
}

func SubContextFromMuxInbound(ctx context.Context) context.Context {
	newOutbounds := []*Outbound{{}}

	content := ContentFromContext(ctx)
	newContent := Content{}
	if content != nil {
		newContent = *content
		// Clear attributes for sub-context; do not inherit mux parent's attributes
		newContent.Attributes = nil
	}
	return ContextWithContent(ContextWithOutbounds(ctx, newOutbounds), &newContent)
}

func OutboundsFromContext(ctx context.Context) []*Outbound {
	if outbounds, ok := ctx.Value(outboundSessionKey).([]*Outbound); ok {
		return outbounds
	}
	return nil
}

func ContextWithContent(ctx context.Context, content *Content) context.Context {
	return context.WithValue(ctx, contentSessionKey, content)
}

func ContentFromContext(ctx context.Context) *Content {
	if content, ok := ctx.Value(contentSessionKey).(*Content); ok {
		return content
	}
	return nil
}

func SkipDNSResolveFromContext(ctx context.Context) bool {
	content := ContentFromContext(ctx)
	return content != nil && content.SkipDNSResolve
}

func ContextWithIsReverseMux(ctx context.Context, isReverseMux bool) context.Context {
	return context.WithValue(ctx, isReverseMuxKey, isReverseMux)
}

func IsReverseMuxFromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(isReverseMuxKey).(bool); ok {
		return val
	}
	return false
}

func ContextWithSockopt(ctx context.Context, s *Sockopt) context.Context {
	return context.WithValue(ctx, sockoptSessionKey, s)
}

func SockoptFromContext(ctx context.Context) *Sockopt {
	if sockopt, ok := ctx.Value(sockoptSessionKey).(*Sockopt); ok {
		return sockopt
	}
	return nil
}

func GetForcedOutboundTagFromContext(ctx context.Context) string {
	if ContentFromContext(ctx) == nil {
		return ""
	}
	return ContentFromContext(ctx).Attribute("forcedOutboundTag")
}

func SetForcedOutboundTagToContext(ctx context.Context, tag string) context.Context {
	if contentFromContext := ContentFromContext(ctx); contentFromContext == nil {
		ctx = ContextWithContent(ctx, &Content{})
	}
	ContentFromContext(ctx).SetAttribute("forcedOutboundTag", tag)
	return ctx
}

type TrackedRequestErrorFeedback interface {
	SubmitError(err error)
}

func SubmitOutboundErrorToOriginator(ctx context.Context, err error) {
	if errorTracker := ctx.Value(trackedConnectionErrorKey); errorTracker != nil {
		errorTracker := errorTracker.(TrackedRequestErrorFeedback)
		errorTracker.SubmitError(err)
	}
}

func TrackedConnectionError(ctx context.Context, tracker TrackedRequestErrorFeedback) context.Context {
	return context.WithValue(ctx, trackedConnectionErrorKey, tracker)
}

func ContextWithDispatcher(ctx context.Context, dispatcher routing.Dispatcher) context.Context {
	return context.WithValue(ctx, dispatcherKey, dispatcher)
}

func DispatcherFromContext(ctx context.Context) routing.Dispatcher {
	if dispatcher, ok := ctx.Value(dispatcherKey).(routing.Dispatcher); ok {
		return dispatcher
	}
	return nil
}

func ContextWithTimeoutOnly(ctx context.Context, only bool) context.Context {
	return context.WithValue(ctx, timeoutOnlyKey, only)
}

func TimeoutOnlyFromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(timeoutOnlyKey).(bool); ok {
		return val
	}
	return false
}

func ContextWithAllowedNetwork(ctx context.Context, network net.Network) context.Context {
	return context.WithValue(ctx, allowedNetworkKey, network)
}

func AllowedNetworkFromContext(ctx context.Context) net.Network {
	if val, ok := ctx.Value(allowedNetworkKey).(net.Network); ok {
		return val
	}
	return net.Network_Unknown
}

func ContextWithFullHandler(ctx context.Context, handler outbound.Handler) context.Context {
	return context.WithValue(ctx, fullHandlerKey, handler)
}

func FullHandlerFromContext(ctx context.Context) outbound.Handler {
	if val, ok := ctx.Value(fullHandlerKey).(outbound.Handler); ok {
		return val
	}
	return nil
}

func ContextWithMitmAlpn11(ctx context.Context, alpn11 bool) context.Context {
	return context.WithValue(ctx, mitmAlpn11Key, alpn11)
}

func MitmAlpn11FromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(mitmAlpn11Key).(bool); ok {
		return val
	}
	return false
}

func ContextWithMitmServerName(ctx context.Context, serverName string) context.Context {
	return context.WithValue(ctx, mitmServerNameKey, serverName)
}

func MitmServerNameFromContext(ctx context.Context) string {
	if val, ok := ctx.Value(mitmServerNameKey).(string); ok {
		return val
	}
	return ""
}

// ContextWithVisionFlow marks the context as carrying a VLESS Vision flow.
// Transport layers check this to skip kTLS-producing Rust native paths,
// since Vision strips outer TLS and kTLS is incompatible.
func ContextWithVisionFlow(ctx context.Context, vision bool) context.Context {
	return context.WithValue(ctx, visionFlowKey, vision)
}

// VisionFlowFromContext reports whether the context carries a Vision flow.
func VisionFlowFromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(visionFlowKey).(bool); ok {
		return val
	}
	return false
}

// ContextWithVisionSharedParent marks the context as using main-compatible
// Vision behavior for shared mux/rvs parents.
func ContextWithVisionSharedParent(ctx context.Context, shared bool) context.Context {
	return context.WithValue(ctx, visionSharedParentKey, shared)
}

// VisionSharedParentFromContext reports whether the context should keep Vision
// handling on the main-compatible shared-parent lane.
func VisionSharedParentFromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(visionSharedParentKey).(bool); ok {
		return val
	}
	return false
}

// ContextWithVisionSignal stores the per-flow Vision command channel.
func ContextWithVisionSignal(ctx context.Context, ch chan VisionSignal) context.Context {
	return context.WithValue(ctx, visionSignalKey, ch)
}

// VisionSignalFromContext returns the per-flow Vision command channel if present.
func VisionSignalFromContext(ctx context.Context) chan VisionSignal {
	if val, ok := ctx.Value(visionSignalKey).(chan VisionSignal); ok {
		return val
	}
	return nil
}

func ContextWithVisionTimestamps(ctx context.Context, timestamps *VisionTimestamps) context.Context {
	return context.WithValue(ctx, visionTimestampsKey, timestamps)
}

func VisionTimestampsFromContext(ctx context.Context) *VisionTimestamps {
	if val, ok := ctx.Value(visionTimestampsKey).(*VisionTimestamps); ok {
		return val
	}
	return nil
}

func ContextWithVisionRawWriterProof(ctx context.Context, proof *VisionRawWriterProof) context.Context {
	return context.WithValue(ctx, visionRawWriterProofKey, proof)
}

func VisionRawWriterProofFromContext(ctx context.Context) *VisionRawWriterProof {
	if val, ok := ctx.Value(visionRawWriterProofKey).(*VisionRawWriterProof); ok {
		return val
	}
	return nil
}

func ContextWithFlowTimings(ctx context.Context, timings *FlowTimings) context.Context {
	return context.WithValue(ctx, flowTimingsKey, timings)
}

func FlowTimingsFromContext(ctx context.Context) *FlowTimings {
	if val, ok := ctx.Value(flowTimingsKey).(*FlowTimings); ok {
		return val
	}
	return nil
}

func ContextWithStreamSettings(ctx context.Context, streamSettings any) context.Context {
	return context.WithValue(ctx, streamSettingsKey, streamSettings)
}

func StreamSettingsFromContext(ctx context.Context) any {
	return ctx.Value(streamSettingsKey)
}
