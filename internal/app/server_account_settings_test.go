package app

import (
	"context"
	"errors"
	"testing"
	"time"

	waappv1 "github.com/byte-v-forge/wa-app/gen/go/byte/v/forge/waapp/v1"
)

func TestGetTwoFactorAuthStatusRemoteFailureReturnsCachedStatusWithError(t *testing.T) {
	store := newAccountSettingsTestStore()
	account := &waappv1.WAAccount{
		WaAccountId: "waacc_1",
		Status:      waappv1.WAAccountStatus_WA_ACCOUNT_STATUS_ACTIVE,
		TwoFactorAuth: &waappv1.TwoFactorAuthStatus{
			EmailConfigured: true,
			EmailAddress:    "user@example.com",
		},
	}
	loginState := activeAccountSettingsLoginState(account.GetWaAccountId(), "wacp_1", "waid_1", "walogin_1")
	store.account = account
	store.loginState = loginState
	store.profile = &waappv1.ClientProfile{ClientProfileId: loginState.GetClientProfileId(), ProtocolProfileId: "waproto_native"}
	store.protocol = &waappv1.ProtocolProfile{ProtocolProfileId: "waproto_native", AppVersion: defaultWAAppVersion}

	server := NewServer(store, nil, accountSettingsEngineFunc(func(context.Context, EngineAccountSettingsInput) EngineAccountSettingsResult {
		return EngineAccountSettingsResult{Err: NewError(waappv1.WaErrorCode_WA_ERROR_CODE_REJECTED, accountSettingsRequestTimeoutMessage, true)}
	}), fixedClock{}, fixedIDs{})
	server.longConnections = nil

	resp, err := server.GetTwoFactorAuthStatus(context.Background(), &waappv1.GetTwoFactorAuthStatusRequest{
		Context:       &waappv1.RequestContext{RequestId: "req_1"},
		Selector:      &waappv1.AccountLoginSelector{WaAccountId: account.GetWaAccountId()},
		RemoteRefresh: true,
	})
	if err != nil {
		t.Fatalf("GetTwoFactorAuthStatus returned error: %v", err)
	}
	if resp.GetError().GetMessage() != accountSettingsRequestTimeoutMessage {
		t.Fatalf("expected timeout error to be returned, got %#v", resp.GetError())
	}
	if resp.GetStatus().GetEmailAddress() != "user@example.com" {
		t.Fatalf("expected cached status to be preserved, got %#v", resp.GetStatus())
	}
	if store.savedAccount != nil {
		t.Fatalf("remote refresh failure should not overwrite cached account status")
	}
}

func TestApplyAccountSettingsRetriesWithBaseRunnerAfterRetryableLongConnectionFailure(t *testing.T) {
	store := newAccountSettingsTestStore()
	account := &waappv1.WAAccount{WaAccountId: "waacc_1", Status: waappv1.WAAccountStatus_WA_ACCOUNT_STATUS_ACTIVE}
	loginState := activeAccountSettingsLoginState(account.GetWaAccountId(), "wacp_1", "waid_1", "walogin_1")
	store.account = account
	store.loginState = loginState
	store.profile = &waappv1.ClientProfile{ClientProfileId: loginState.GetClientProfileId(), ProtocolProfileId: "waproto_native"}
	store.protocol = &waappv1.ProtocolProfile{ProtocolProfileId: "waproto_native", AppVersion: defaultWAAppVersion}

	baseCalls := 0
	baseRunner := accountSettingsEngineFunc(func(context.Context, EngineAccountSettingsInput) EngineAccountSettingsResult {
		baseCalls++
		return EngineAccountSettingsResult{}
	})
	server := NewServer(store, nil, baseRunner, fixedClock{}, fixedIDs{})
	longRunner := accountSettingsEngineFunc(func(context.Context, EngineAccountSettingsInput) EngineAccountSettingsResult {
		return EngineAccountSettingsResult{Err: NewError(waappv1.WaErrorCode_WA_ERROR_CODE_REJECTED, "transient long connection failure", true)}
	})
	server.longConnections = &LongConnectionManager{entries: map[string]*longConnectionEntry{
		longConnectionKey(loginState): {cancel: func() {}, runner: longRunner},
	}}

	resp, err := server.SetTwoFactorAuthSettings(context.Background(), &waappv1.SetTwoFactorAuthSettingsRequest{
		Context:  &waappv1.RequestContext{RequestId: "req_1"},
		Selector: &waappv1.AccountLoginSelector{WaAccountId: account.GetWaAccountId()},
		Pin:      &waappv1.SensitiveText{Value: "123456"},
	})
	if err != nil {
		t.Fatalf("SetTwoFactorAuthSettings returned error: %v", err)
	}
	if resp.GetError() != nil {
		t.Fatalf("expected fallback retry to clear error, got %#v", resp.GetError())
	}
	if baseCalls != 1 {
		t.Fatalf("expected base runner fallback once, got %d calls", baseCalls)
	}
}

func TestAccountSettingsRequestErrorIncludesStreamConflictReason(t *testing.T) {
	err := accountSettingsRequestError(errors.New("chatd iq read failed: server sent stream:error children=conflict"))
	appErr := ToProtoError(err)
	if appErr.GetMessage() != "native account settings request failed: stream conflict" {
		t.Fatalf("expected stream conflict reason, got %#v", appErr)
	}
	if appErr.GetRetryable() {
		t.Fatalf("stream conflict should not be marked retryable")
	}
}

func TestAccountSettingsRequestErrorTreatsTimedOutAsRetryable(t *testing.T) {
	err := accountSettingsRequestError(errors.New("chatd iq read timed out"))
	appErr := ToProtoError(err)
	if appErr.GetMessage() != accountSettingsRequestTimeoutMessage {
		t.Fatalf("expected timeout message, got %#v", appErr)
	}
	if !appErr.GetRetryable() {
		t.Fatalf("timed out account settings error should be retryable")
	}
}

type accountSettingsEngineFunc func(context.Context, EngineAccountSettingsInput) EngineAccountSettingsResult

func (f accountSettingsEngineFunc) ApplyAccountSettings(ctx context.Context, input EngineAccountSettingsInput) EngineAccountSettingsResult {
	return f(ctx, input)
}
func (f accountSettingsEngineFunc) PrepareClientProfile(context.Context, EngineProfileInput) error {
	return nil
}
func (f accountSettingsEngineFunc) ProbeAccount(context.Context, EngineRegistrationInput) EngineProbeResult {
	return EngineProbeResult{}
}
func (f accountSettingsEngineFunc) RequestVerificationCode(context.Context, EngineRegistrationInput) EngineCodeResult {
	return EngineCodeResult{}
}
func (f accountSettingsEngineFunc) SubmitVerificationCode(context.Context, EngineSubmitInput) EngineRegisterResult {
	return EngineRegisterResult{}
}
func (f accountSettingsEngineFunc) CheckLoginState(context.Context, EngineLoginCheckInput) EngineLoginCheckResult {
	return EngineLoginCheckResult{}
}
func (f accountSettingsEngineFunc) ReceiveMessageBatch(context.Context, EngineMessageInput) EngineMessageBatchResult {
	return EngineMessageBatchResult{}
}
func (f accountSettingsEngineFunc) DecryptMessage(context.Context, EngineDecryptInput) EngineDecryptResult {
	return EngineDecryptResult{}
}

type accountSettingsTestStore struct {
	account      *waappv1.WAAccount
	savedAccount *waappv1.WAAccount
	loginState   *waappv1.LoginState
	profile      *waappv1.ClientProfile
	protocol     *waappv1.ProtocolProfile
}

func newAccountSettingsTestStore() *accountSettingsTestStore { return &accountSettingsTestStore{} }
func (s *accountSettingsTestStore) Close()                   {}
func (s *accountSettingsTestStore) SaveAppArtifact(context.Context, *waappv1.AppArtifact) error {
	return nil
}
func (s *accountSettingsTestStore) GetAppArtifact(context.Context, string) (*waappv1.AppArtifact, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) SaveProtocolProfile(context.Context, *waappv1.ProtocolProfile) error {
	return nil
}
func (s *accountSettingsTestStore) GetProtocolProfile(context.Context, string) (*waappv1.ProtocolProfile, error) {
	if s.protocol == nil {
		return nil, errors.New("protocol not found")
	}
	return s.protocol, nil
}
func (s *accountSettingsTestStore) SaveWAAccount(_ context.Context, account *waappv1.WAAccount) error {
	s.savedAccount = account
	s.account = account
	return nil
}
func (s *accountSettingsTestStore) GetWAAccount(context.Context, string) (*waappv1.WAAccount, error) {
	if s.account == nil {
		return nil, errors.New("account not found")
	}
	if s.account.GetWaAccountId() == "" {
		return nil, errors.New("account id not set")
	}
	return s.account, nil
}
func (s *accountSettingsTestStore) FindWAAccountByPhone(context.Context, string) (*waappv1.WAAccount, error) {
	return nil, errors.New("account not found")
}
func (s *accountSettingsTestStore) ListWAAccounts(context.Context, string, int) ([]*waappv1.WAAccount, string, error) {
	return nil, "", nil
}
func (s *accountSettingsTestStore) DeleteWAAccount(context.Context, string) error { return nil }
func (s *accountSettingsTestStore) SaveClientProfile(context.Context, *waappv1.ClientProfile) error {
	return nil
}
func (s *accountSettingsTestStore) GetClientProfile(context.Context, string) (*waappv1.ClientProfile, error) {
	if s.profile == nil {
		return nil, errors.New("profile not found")
	}
	return s.profile, nil
}
func (s *accountSettingsTestStore) ListClientProfiles(context.Context, string, string, int) ([]*waappv1.ClientProfile, string, error) {
	return nil, "", nil
}
func (s *accountSettingsTestStore) SaveNativeState(context.Context, string, nativeState) error {
	return nil
}
func (s *accountSettingsTestStore) GetNativeState(context.Context, string) (nativeState, error) {
	return nativeState{}, nil
}
func (s *accountSettingsTestStore) SaveAccountProbe(context.Context, *waappv1.AccountProbe) error {
	return nil
}
func (s *accountSettingsTestStore) SaveVerificationRequest(context.Context, *waappv1.VerificationCodeRequestRecord) error {
	return nil
}
func (s *accountSettingsTestStore) GetVerificationRequest(context.Context, string) (*waappv1.VerificationCodeRequestRecord, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) SaveRegistration(context.Context, *waappv1.RegistrationRecord) error {
	return nil
}
func (s *accountSettingsTestStore) GetRegistration(context.Context, string) (*waappv1.RegistrationRecord, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) SaveLoginState(context.Context, *waappv1.LoginState, string) error {
	return nil
}
func (s *accountSettingsTestStore) GetLoginState(context.Context, string) (*waappv1.LoginState, error) {
	return s.loginState, nil
}
func (s *accountSettingsTestStore) GetActiveLoginState(context.Context, string, string) (*waappv1.LoginState, error) {
	return s.loginState, nil
}
func (s *accountSettingsTestStore) ListActiveLoginStates(context.Context) ([]LoginStateRecord, error) {
	return []LoginStateRecord{{LoginState: s.loginState}}, nil
}
func (s *accountSettingsTestStore) GetLoginStateByRegistration(context.Context, string) (*waappv1.LoginState, error) {
	return s.loginState, nil
}
func (s *accountSettingsTestStore) GetLoginStateByRegisteredIdentity(context.Context, string) (*waappv1.LoginState, error) {
	return s.loginState, nil
}
func (s *accountSettingsTestStore) SaveMessageSession(context.Context, *waappv1.MessageSession) error {
	return nil
}
func (s *accountSettingsTestStore) GetMessageSession(context.Context, string) (*waappv1.MessageSession, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) CloseStaleOpenMessageSessions(context.Context, time.Time) (int64, error) {
	return 0, nil
}
func (s *accountSettingsTestStore) SaveInboundMessages(context.Context, []*waappv1.InboundMessage) error {
	return nil
}
func (s *accountSettingsTestStore) GetInboundMessage(context.Context, string) (*waappv1.InboundMessage, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) ListPendingEncryptedInboundMessages(context.Context, string, string, int) ([]*waappv1.InboundMessage, error) {
	return nil, nil
}
func (s *accountSettingsTestStore) ListUnreadInboundMessagesByContactRefs(context.Context, string, []string, int) ([]*waappv1.InboundMessage, error) {
	return nil, nil
}
func (s *accountSettingsTestStore) ListAccountMessages(context.Context, string, []string, string, int, bool) ([]*waappv1.AccountMessage, string, error) {
	return nil, "", nil
}
func (s *accountSettingsTestStore) SaveDecryptedMessage(context.Context, *waappv1.DecryptedMessage) error {
	return nil
}
func (s *accountSettingsTestStore) GetDecryptedMessage(context.Context, string) (*waappv1.DecryptedMessage, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) SaveCandidates(context.Context, []*waappv1.ExtractedCandidate) error {
	return nil
}
func (s *accountSettingsTestStore) SaveOTPMessage(context.Context, *waappv1.OtpMessage) error {
	return nil
}
func (s *accountSettingsTestStore) ListAccountOTPMessages(context.Context, string, string, int, bool) ([]*waappv1.OtpMessage, string, error) {
	return nil, "", nil
}
func (s *accountSettingsTestStore) SaveWAContacts(context.Context, []*waappv1.WAContact) error {
	return nil
}
func (s *accountSettingsTestStore) GetWAContact(context.Context, string) (*waappv1.WAContact, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) GetWAContactByRef(context.Context, string, string) (*waappv1.WAContact, error) {
	return nil, errors.New("not implemented")
}
func (s *accountSettingsTestStore) ListWAContacts(context.Context, string, string, int) ([]*waappv1.WAContact, string, error) {
	return nil, "", nil
}
func (s *accountSettingsTestStore) DeleteWAContact(context.Context, string, []string, time.Time) (DeleteWAContactResult, error) {
	return DeleteWAContactResult{}, nil
}

func activeAccountSettingsLoginState(accountID string, profileID string, identityID string, loginStateID string) *waappv1.LoginState {
	return &waappv1.LoginState{
		LoginStateId:         loginStateID,
		WaAccountId:          accountID,
		ClientProfileId:      profileID,
		RegisteredIdentityId: identityID,
		Status:               waappv1.LoginStateStatus_LOGIN_STATE_STATUS_ACTIVE,
	}
}

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Unix(1700000000, 0).UTC() }

type fixedIDs struct{}

func (fixedIDs) NewID(prefix string) string { return prefix + "fixed" }
