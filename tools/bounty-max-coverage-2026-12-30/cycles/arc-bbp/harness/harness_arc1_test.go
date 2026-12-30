package v1

// LOCAL HARNESS (mitred cycle arc-bbp, not upstream): proves ARC-1 behaviour
// against the real Service.Sign code path with a real Ed25519 key standing in
// for the enclave. No network, no live infrastructure.

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/circlefin/arc-remote-signer/proto/pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type harnessEnclave struct {
	priv ed25519.PrivateKey
	pb.EnclaveServiceClient
}

func (h *harnessEnclave) SignMessage(_ context.Context, req *pb.SignMessageRequest, _ ...grpc.CallOption) (*pb.SignMessageResponse, error) {
	return &pb.SignMessageResponse{Signature: ed25519.Sign(h.priv, req.Message)}, nil
}
func (h *harnessEnclave) GetPublicKey(_ context.Context, _ *pb.GetPublicKeyRequest, _ ...grpc.CallOption) (*pb.GetPublicKeyResponse, error) {
	return &pb.GetPublicKeyResponse{PublicKey: []byte(h.priv.Public().(ed25519.PublicKey))}, nil
}
func (h *harnessEnclave) Initialize(_ context.Context, _ *pb.InitializeRequest, _ ...grpc.CallOption) (*pb.InitializeResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not used")
}
func (h *harnessEnclave) GenerateKey(_ context.Context, _ *pb.GenerateKeyRequest, _ ...grpc.CallOption) (*pb.GenerateKeyResponse, error) {
	return nil, status.Error(codes.Unimplemented, "not used")
}

func TestHarnessARC1_UnauthenticatedArbitraryAndConflictingSigning(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	svc := &Service{
		enclavePvd: &harnessEnclave{priv: priv},
		loadedKey:  &keyState{publicKey: pub},
	}
	// No credentials, no metadata, no caller identity — a bare context.
	ctx := context.Background()
	// Two mutually conflicting "votes": same height/round semantics are not
	// even representable in the v1 request; both are signed as raw bytes.
	msgA := []byte("vote:height=100,round=0,value=AAA")
	msgB := []byte("vote:height=100,round=0,value=BBB")
	rA, err := svc.Sign(ctx, &pb.SignRequest{Message: msgA})
	require.NoError(t, err)
	rB, err := svc.Sign(ctx, &pb.SignRequest{Message: msgB})
	require.NoError(t, err)
	require.True(t, ed25519.Verify(pub, msgA, rA.Signature), "signature A must verify")
	require.True(t, ed25519.Verify(pub, msgB, rB.Signature), "signature B must verify — conflicting message also signed (equivocation oracle)")

	// Clean control: the only rejections that exist are empty message / uninitialised.
	_, err = svc.Sign(ctx, &pb.SignRequest{Message: nil})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	empty := &Service{enclavePvd: &harnessEnclave{priv: priv}}
	_, err = empty.Sign(ctx, &pb.SignRequest{Message: msgA})
	require.Equal(t, codes.Internal, status.Code(err))
}
