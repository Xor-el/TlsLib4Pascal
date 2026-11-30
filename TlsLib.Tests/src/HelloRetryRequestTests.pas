{ *********************************************************************************** }
{ *                                 TlsLib Library                                  * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit HelloRetryRequestTests;

interface

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

uses
  TlpClock,
  SysUtils,
  Classes,
{$IFDEF FPC}
  fpcunit,
  testregistry,
{$ELSE}
  TestFramework,
{$ENDIF FPC}
  TlpTlsAlert,
  TlpTlsVersion,
  TlpCryptoDomainTypes,
  TlpISecretBuffer,
  TlpIKeyExchangePrivateKey,
  TlpSecretBuffer,
  TlpNamedGroups,
  TlpNegotiationTypes,
  TlpNegotiationPolicy,
  TlpCipherSuiteRegistry,
  TlpCoreExtensions,
  TlpExtensionVector,
  TlpEchExtension,
  TlpExtensionContext,
  TlpITlsExtension,
  TlpExtensionBlockCodec,
  TlpHandshakeMessage,
  TlpHandshakeMessages,
  TlpHelloRetryCookie,
  TlpTlsCredential,
  TlpCredentialResolvers,
  TlpHandshakeEffect,
  TlpIHandshakeMachine,
  TlpTls13ClientStateMachine,
  TlpTls13ServerStateMachine,
  TlpIEch,
  TlpEchServer,
  TlpArrayUtilities,
  TlpTlsLibExceptions,
  TlpGrease,
  TlpINamedGroup,
  TlpISession,
  MockCryptoProvider,
  MockNamedGroups,
  MockSessionStores,
  TlsLibHandshakeTestBase,
  SupportHandshakeDecoder;

type
  TTestHelloRetryRequest = class(TTlsLibHandshakeTestCase)
  private
    FHrr: TStringList;
    function CookieSecret: ISecretBuffer;
    function Vec(const AName: string): TBytes;
    function BuildHrr(AGroup, ASuite: UInt16; const ACookie, ASessionId: TBytes;
      ASelectedVersion: UInt16): TBytes;
    /// <summary>The retry ClientHello; an AServerName of 'server' is the RFC 8448 first hello's
    /// name, and an empty one omits the extension.</summary>
    function BuildClientHello2(AGroup: UInt16; const AKeyShare, ACookie,
      ASessionId: TBytes; ASuite: UInt16; const AServerName: string): TBytes;
    function CookieFromHrr(const AHrr: TBytes): TBytes;
    /// <summary>The second ClientHello after a cookie of ACookieLength bytes; nil and the alert
    /// when the retry aborts.</summary>
    function RetryHello(ACookieLength: Int32; out AAlert: TTlsAlertDescription): TBytes;
    /// <summary>The largest cookie the second ClientHello's extensions block holds.</summary>
    function CookieRoom: Int32;
    function NewSecp256r1Server(const AVerbatimCookie: TBytes): IHandshakeMachine; overload;
    function NewSecp256r1Server(const AVerbatimCookie: TBytes;
      const AEchPolicy: IEchServerPolicy): IHandshakeMachine; overload;
    /// <summary>AFramedClientHello with an ech extension carrying AEchBody appended.</summary>
    function WithEch(const AFramedClientHello, AEchBody: TBytes): TBytes;
    function WithInnerEch(const AFramedClientHello: TBytes): TBytes;
    function WithOuterEch(const AFramedClientHello: TBytes): TBytes;
    /// <summary>AFramedClientHello carrying the random of AFramedFirstHello, as a retry that keeps
    /// the first hello's random does.</summary>
    function WithRandomOf(const AFramedClientHello, AFramedFirstHello: TBytes): TBytes;
    function NewRetryClient: IHandshakeMachine; overload;
    function NewRetryClient(ADualVersion: Boolean): IHandshakeMachine; overload;
    /// <summary>The server's verdict on a conformant retry ClientHello whose legacy_version is
    /// ALegacyVersion: whether it aborts, and with which alert.</summary>
    function RetryVerdictForLegacyVersion(ALegacyVersion: UInt16;
      out AAlert: TTlsAlertDescription): Boolean;
    /// <summary>The inputs of a client offering AOffered, led by ALead.</summary>
    function ShareParams(const AOffered: TArray<UInt16>; ALead: UInt16; AGrease: Boolean;
      const AGroups: INamedGroupRegistry; const ACache: ISessionCache): TClientHandshakeParams;
    /// <summary>A started ShareParams client and its first ClientHello.</summary>
    function NewShareClient(const AOffered: TArray<UInt16>; ALead: UInt16; AGrease: Boolean;
      const AGroups: INamedGroupRegistry; const ACache: ISessionCache;
      out AHello: TBytes): IHandshakeMachine;
    /// <summary>NewShareClient over the default groups, leading with the hybrid of
    /// [X25519MLKEM768, SecP256r1MLKEM768, X25519, secp256r1].</summary>
    function NewHybridLeadClient(AGrease: Boolean; const ACache: ISessionCache;
      out AHello: TBytes): IHandshakeMachine;
    function KeyShareExtensionBytes(const AFramedHello: TBytes): TBytes;
    /// <summary>A ServerHello answering a NewShareClient hello with AShare for AGroup.</summary>
    function ServerHelloSelecting(AGroup: UInt16; const AShare: TBytes): TBytes;
    /// <summary>Three doubles (a hybrid, X25519, secp256r1) whose released keys are listed in
    /// AReleased. An empty AHybridSecret or AClassicalShare makes that group fail.</summary>
    function TrackedGroups(const AReleased: TStrings;
      const AHybridSecret, AClassicalShare: TBytes): INamedGroupRegistry;
    /// <summary>A started client over TrackedGroups, led by the hybrid.</summary>
    function NewTrackedClient(const AReleased: TStrings;
      const AHybridSecret: TBytes): IHandshakeMachine;
    /// <summary>Checks that AClient refuses a ServerHello selecting AGroup as a group it did not
    /// key-share, before any decapsulation could refuse the share itself.</summary>
    procedure CheckUnsharedGroupRefused(const AClient: IHandshakeMachine; AGroup: UInt16);
  protected
    procedure SetUp; override;
  published
    procedure TestServerEmitsRfc8448Section5HelloRetryRequestByteExact;
    procedure TestCookieMintVerifyRoundTrip;
    procedure TestCookieRejectsTamperedTag;
    procedure TestClientHandlesHelloRetryRequestEmitsSecondClientHello;
    procedure TestLargestCookieThatFitsIsDecodedByTheReader;
    procedure TestCookieOneByteBeyondTheRoomAborts;
    procedure TestClientAbortsWhenTheEchoedCookieOverflowsTheSecondClientHello;
    procedure TestClientRejectsSecondHelloRetryRequest;
    procedure TestSecondHelloRetryRequestSaysWhy;
    procedure TestClientRejectsHelloRetryWithTls12Suite;
    procedure TestClientRejectsHelloRetryUnofferedGroup;
    procedure TestClientRejectsHelloRetryWithoutSupportedVersions;
    procedure TestClientRejectsHelloRetrySelectingTls12;
    procedure TestClientRejectsHelloRetryWithBadLegacyVersion;
    procedure TestClientRejectsHelloRetryWithGroupZero;
    procedure TestServerRejectsSecondClientHelloWithoutCookie;
    procedure TestServerRejectsTamperedCookie;
    procedure TestServerRejectsCookieMintedForAnotherFirstClientHello;
    procedure TestServerRejectsUnexpectedMessageDuringRetryWait;
    procedure TestServerRejectsRetryClientHelloThatChangesSuite;
    procedure TestServerAcceptsRetryClientHelloWithLegacyVersion0303;
    procedure TestServerRejectsRetryClientHelloWithLegacyVersion0304;
    procedure TestServerRejectsRetryClientHelloWithLegacyVersion0000;
    procedure TestServerRejectsFirstClientHelloWithLegacyVersion0302;
    procedure TestServerRejectsRetryClientHelloThatChangesSessionId;
    procedure TestServerRejectsRetryClientHelloThatChangesServerName;
    procedure TestServerRejectsInnerEchInRetryClientHello;
    procedure TestBackendServerAcceptsInnerEchInRetryClientHello;
    procedure TestBackendServerRejectsOuterEchInRetryClientHello;
    procedure TestBackendServerRejectsRetryClientHelloWithAChangedRandom;
    procedure TestBackendServerRejectsRetryClientHelloWithoutTheInnerMarker;
    procedure TestBackendServerRejectsRetryClientHelloThatAddsTheInnerMarker;
    procedure TestHybridLeadSendsGreaseHybridAndClassicalShares;
    procedure TestHybridLeadWithoutGreaseSendsTwoShares;
    procedure TestClassicalShareKeyIsIndependentOfTheHybridLeg;
    procedure TestClassicalLeadSendsOneShare;
    procedure TestHybridOnlyOfferSendsOneShare;
    procedure TestClassicalShareIsTheFirstOfferedClassicalGroup;
    procedure TestHintNamingTheClassicalShareKeepsBothShares;
    procedure TestHintNamingAnotherClassicalGroupLeadsWithItAlone;
    procedure TestHybridHintOnAClassicalLeadAddsTheClassicalShareInOfferOrder;
    procedure TestServerSelectingTheClassicalShareSetsTheHint;
    procedure TestClientRejectsServerHelloSelectingAnUnsharedGroup;
    procedure TestClientRejectsServerHelloSelectingTheGreaseGroup;
    procedure TestClientRejectsHelloRetryNamingTheClassicalShare;
    procedure TestClientRejectsHelloRetryNamingTheHybridShare;
    procedure TestGroupRetrySendsTheRequestedShareAlone;
    procedure TestServerHelloAfterAGroupRetryCannotSelectTheDroppedShare;
    procedure TestCookieOnlyRetryRepeatsTheKeyShares;
    procedure TestSelectingTheLeadReleasesBothKeys;
    procedure TestSelectingTheClassicalShareReleasesBothKeys;
    procedure TestGroupRetryReleasesBothKeys;
    procedure TestFailedDecapsulationReleasesBothKeys;
    procedure TestFailedKeyGenerationReleasesTheKeyAlreadyMade;
  end;

implementation

{ TTestHelloRetryRequest }

procedure TTestHelloRetryRequest.SetUp;
begin
  inherited SetUp;
  FHrr := Own<TStringList>(LoadVectorFields('Rfc8448/HelloRetryRequest.txt'));
end;

function TTestHelloRetryRequest.CookieSecret: ISecretBuffer;
var
  LBytes: TBytes;
  LI: Int32;
begin
  LBytes := nil;
  SetLength(LBytes, 32);
  for LI := 0 to 31 do
    LBytes[LI] := Byte($A0 + LI);
  Result := TSecretBuffer.From(LBytes);
end;

function TTestHelloRetryRequest.Vec(const AName: string): TBytes;
begin
  Result := DecodeHex(FHrr.Values[AName]);
end;

function TTestHelloRetryRequest.BuildHrr(AGroup, ASuite: UInt16;
  const ACookie, ASessionId: TBytes; ASelectedVersion: UInt16): TBytes;
var
  LCodec: IExtensionBlockCodec;
  LContext: TExtensionContext;
  LHello: TTlsServerHello;
begin
  LCodec := TExtensionBlockCodec.Create(TCoreExtensions.CreateDefaultRegistry);
  LContext := TExtensionContext.Create;
  try
    LContext.HelloRetryGroup := AGroup;
    LContext.Cookie := ACookie;
    // 0 omits supported_versions from the HelloRetryRequest (the codec produces nothing for 0)
    LContext.SelectedVersion := ASelectedVersion;
    LHello.Random := THelloRetryRequest.SentinelRandom;
    LHello.LegacySessionIdEcho := ASessionId;
    LHello.CipherSuite := ASuite;
    LHello.Extensions := LCodec.ProduceBlock(LContext,
      TTlsExtensionContextKind.HelloRetryRequest);
  finally
    LContext.Free;
  end;
  Result := THandshakeFraming.Frame(TTlsHandshakeType.ServerHello,
    THandshakeMessages.EncodeServerHello(LHello));
end;

function TTestHelloRetryRequest.BuildClientHello2(AGroup: UInt16;
  const AKeyShare, ACookie, ASessionId: TBytes; ASuite: UInt16;
  const AServerName: string): TBytes;
var
  LCodec: IExtensionBlockCodec;
  LContext: TExtensionContext;
  LHello: TTlsClientHello;
begin
  if ASuite = 0 then
    ASuite := TCipherSuites13.Aes128GcmSha256;
  LCodec := TExtensionBlockCodec.Create(TCoreExtensions.CreateDefaultRegistry);
  LContext := TExtensionContext.Create;
  try
    LContext.SupportedVersions := TArray<UInt16>.Create(TlsWireVersionTls13);
    LContext.SupportedGroups := TArray<UInt16>.Create(AGroup,
      TNamedGroupCatalog.X25519);
    LContext.SignatureSchemes := TArray<UInt16>.Create(
      TSignatureSchemes.EcdsaSecp256r1Sha256);
    LContext.Cookie := ACookie;
    LContext.ServerName := AServerName;
    SetLength(LContext.ClientKeyShares, 1);
    LContext.ClientKeyShares[0].Group := AGroup;
    LContext.ClientKeyShares[0].KeyExchange := AKeyShare;
    LHello.Random := nil;
    SetLength(LHello.Random, 32);
    LHello.LegacySessionId := ASessionId;
    LHello.CipherSuites := TArray<UInt16>.Create(ASuite);
    LHello.Extensions := LCodec.ProduceBlock(LContext,
      TTlsExtensionContextKind.ClientHello);
  finally
    LContext.Free;
  end;
  Result := THandshakeFraming.Frame(TTlsHandshakeType.ClientHello,
    THandshakeMessages.EncodeClientHello(LHello));
end;

function TTestHelloRetryRequest.CookieFromHrr(const AHrr: TBytes): TBytes;
var
  LMsg: TTlsHandshakeMessage;
  LHello: TTlsServerHello;
  LCodec: IExtensionBlockCodec;
  LContext: TExtensionContext;
begin
  LMsg := TSupportHandshakeDecoder.HandshakeMessage(AHrr);
  LHello := THandshakeMessages.DecodeServerHello(LMsg.Body);
  LCodec := TExtensionBlockCodec.Create(TCoreExtensions.CreateDefaultRegistry);
  LContext := TExtensionContext.Create;
  try
    LContext.MarkOffered(TExtensionTypes.KeyShare);
    LContext.MarkOffered(TExtensionTypes.Cookie);
    LContext.MarkOffered(TExtensionTypes.SupportedVersions);
    // an accepting ECH backend confirms in the HelloRetryRequest (RFC 9849 sec. 7.2.1)
    LContext.MarkOffered(TExtensionTypes.EncryptedClientHello);
    LCodec.ConsumeBlock(LContext, TTlsExtensionContextKind.HelloRetryRequest,
      LHello.Extensions);
    Result := System.Copy(LContext.Cookie);
  finally
    LContext.Free;
  end;
end;

function TTestHelloRetryRequest.NewSecp256r1Server(
  const AVerbatimCookie: TBytes): IHandshakeMachine;
begin
  Result := NewSecp256r1Server(AVerbatimCookie, nil);
end;

function TTestHelloRetryRequest.WithEch(const AFramedClientHello, AEchBody: TBytes): TBytes;
var
  LHello: TTlsClientHello;
  LExtensions: TExtensionVector;
begin
  LHello := THandshakeMessages.DecodeClientHello(
    System.Copy(AFramedClientHello, 4, System.Length(AFramedClientHello) - 4));
  LExtensions := TExtensionVector.Parse(LHello.Extensions);
  LExtensions.Append(TExtensionEntry.Create(TExtensionTypes.EncryptedClientHello, AEchBody));
  LHello.Extensions := LExtensions.Encode;
  Result := THandshakeFraming.Frame(TTlsHandshakeType.ClientHello,
    THandshakeMessages.EncodeClientHello(LHello));
end;

function TTestHelloRetryRequest.WithInnerEch(const AFramedClientHello: TBytes): TBytes;
begin
  Result := WithEch(AFramedClientHello, TEchExtension.EncodeInner);
end;

function TTestHelloRetryRequest.WithOuterEch(const AFramedClientHello: TBytes): TBytes;
var
  LOuter: TEchOuterClientHello;
begin
  LOuter := Default(TEchOuterClientHello);
  LOuter.CipherSuite.KdfId := THpkeKdf.HKDF_SHA256;
  LOuter.CipherSuite.AeadId := THpkeAead.AES_128_GCM;
  LOuter.ConfigId := $07;
  LOuter.Enc := DecodeHex(StringOfChar('1', 64));
  LOuter.Payload := DecodeHex(StringOfChar('2', 128));
  Result := WithEch(AFramedClientHello, TEchExtension.EncodeOuter(LOuter));
end;

function TTestHelloRetryRequest.WithRandomOf(const AFramedClientHello,
  AFramedFirstHello: TBytes): TBytes;
var
  LHello, LFirst: TTlsClientHello;
begin
  LHello := THandshakeMessages.DecodeClientHello(
    System.Copy(AFramedClientHello, 4, System.Length(AFramedClientHello) - 4));
  LFirst := THandshakeMessages.DecodeClientHello(
    System.Copy(AFramedFirstHello, 4, System.Length(AFramedFirstHello) - 4));
  LHello.Random := LFirst.Random;
  Result := THandshakeFraming.Frame(TTlsHandshakeType.ClientHello,
    THandshakeMessages.EncodeClientHello(LHello));
end;

function TTestHelloRetryRequest.NewSecp256r1Server(
  const AVerbatimCookie: TBytes; const AEchPolicy: IEchServerPolicy): IHandshakeMachine;
var
  LParams: TServerHandshakeParams;
  LCerts: TStringList;
  LCred: TTlsCredential;
begin
  LParams := Default(TServerHandshakeParams);
  LParams.Clock := TSystemClock.Create;
  // a fixed HasHardwareAes=True makes the suite choice deterministically AES-128-GCM
  LParams.Crypto := TFixedAesProvider.Create(Crypto, True);
  LParams.Inspector := Pkix.Certificates;
  LParams.Policy := TNegotiationPolicy.CreateDefault(LParams.Crypto);
  LParams.CipherSuites := TCipherSuiteRegistry.CreateDefault(LParams.Crypto);
  LParams.ExtensionRegistry := TCoreExtensions.CreateDefaultRegistry;
  // the server offers only secp256r1, which the RFC 8448 Section 5 client listed but
  // did not key-share, so the server answers with a HelloRetryRequest
  LParams.Group := TNamedGroups.CreateNistEcdh(LParams.Crypto, 'secp256r1');
  LParams.ServerRandom := DecodeHex(StringOfChar('2', 64));
  LParams.CookieSecret := CookieSecret;
  LParams.EchPolicy := AEchPolicy;
  // a P-256 signing key; its lone capable scheme is ecdsa_secp256r1_sha256, which the
  // negotiation needs when it processes the first ClientHello (before the retry)
  LCerts := LoadVectorFields('Certs/EcP256Chain.txt');
  try
    LCred := Default(TTlsCredential);
    LCred.CertificateChain := TArray<TBytes>.Create(DecodeHex(LCerts.Values['leaf_cert']));
    LCred.PrivateKey := Crypto.Signing.ImportSigningKey(DecodeHex(LCerts.Values['leaf_key']), nil);
    LParams.CredentialResolver := TSniCredentialResolver.ForCredential(LCred);
  finally
    LCerts.Free;
  end;
  Result := TTls13ServerStateMachine.Create(LParams);
  // a preset cookie makes the emitted HelloRetryRequest byte-exact; empty mints one
  if System.Length(AVerbatimCookie) > 0 then
    (Result as ITls13ServerReplay).SetVerbatimRetryCookie(AVerbatimCookie);
  Result.Start;
end;

function TTestHelloRetryRequest.NewRetryClient: IHandshakeMachine;
begin
  Result := NewRetryClient(False);
end;

function TTestHelloRetryRequest.NewRetryClient(ADualVersion: Boolean): IHandshakeMachine;
var
  LParams: TClientHandshakeParams;
begin
  LParams := Default(TClientHandshakeParams);
  LParams.Clock := TSystemClock.Create;
  LParams.Crypto := Crypto;
  LParams.Inspector := Pkix.Certificates;
  LParams.Group := TNamedGroups.CreateX25519(Crypto);
  LParams.GroupCode := TNamedGroupCatalog.X25519;
  // advertises secp256r1 as well, so the server may retry us onto it
  LParams.OfferedGroups := TArray<UInt16>.Create(TNamedGroupCatalog.Secp256r1,
    TNamedGroupCatalog.X25519);
  LParams.GroupRegistry := TNamedGroups.CreateDefaultRegistry(Crypto);
  LParams.ExtensionRegistry := TCoreExtensions.CreateDefaultRegistry;
  if ADualVersion then
  begin
    LParams.CipherSuites := TCipherSuiteRegistry.CreateDualVersion(Crypto);
    LParams.OfferedSuites := TArray<UInt16>.Create(TCipherSuites13.Aes128GcmSha256,
      TCipherSuites12.EcdheRsaAes128GcmSha256);
  end
  else
  begin
    LParams.CipherSuites := TCipherSuiteRegistry.CreateDefault(Crypto);
    LParams.OfferedSuites := TArray<UInt16>.Create(TCipherSuites13.Aes128GcmSha256);
  end;
  LParams.OfferedSchemes := TArray<UInt16>.Create(
    TSignatureSchemes.EcdsaSecp256r1Sha256);
  LParams.ClientRandom := DecodeHex(StringOfChar('1', 64));
  LParams.LegacySessionId := DecodeHex(StringOfChar('3', 64));
  Result := TTls13ClientStateMachine.Create(LParams);
  Result.Start;
end;

procedure TTestHelloRetryRequest.TestServerEmitsRfc8448Section5HelloRetryRequestByteExact;
var
  LServer: IHandshakeMachine;
  LFlight: TArray<TBytes>;
begin
  // feed the RFC 8448 Section 5 ClientHello1; injecting the RFC's cookie as an
  // override makes the emitted HelloRetryRequest byte-exact against the RFC
  LServer := NewSecp256r1Server(Vec('cookie'));
  LFlight := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))));
  CheckEquals(1, System.Length(LFlight),
    'the server answers a share-less ClientHello with a single HelloRetryRequest');
  CheckEqualBytes('HelloRetryRequest byte-exact vs RFC 8448 Section 5',
    Vec('hello_retry_request'), LFlight[0]);
end;

procedure TTestHelloRetryRequest.TestCookieMintVerifyRoundTrip;
var
  LCookie: THelloRetryCookie;
  LMinted, LCh1Hash, LOutHash, LSid, LOutSid: TBytes;
  LSuite, LGroup: UInt16;
begin
  LCookie := THelloRetryCookie.Create(Crypto, CookieSecret);
  try
    LCh1Hash := DecodeHex(StringOfChar('5', 64)); // a 32-byte stand-in transcript hash
    LSid := DecodeHex(StringOfChar('a', 8)); // a 4-byte stand-in legacy_session_id
    LMinted := LCookie.Mint(LCh1Hash, TCipherSuites13.Aes128GcmSha256,
      TNamedGroupCatalog.Secp256r1, LSid);
    CheckTrue(LCookie.TryOpen(LMinted, LOutHash, LSuite, LGroup, LOutSid),
      'a minted cookie verifies');
    CheckEqualBytes('the bound transcript hash round-trips', LCh1Hash, LOutHash);
    CheckEquals(TCipherSuites13.Aes128GcmSha256, LSuite, 'the bound suite round-trips');
    CheckEquals(TNamedGroupCatalog.Secp256r1, LGroup, 'the bound group round-trips');
    CheckEqualBytes('the bound session id round-trips', LSid, LOutSid);
  finally
    LCookie.Free;
  end;
end;

procedure TTestHelloRetryRequest.TestCookieRejectsTamperedTag;
var
  LCookie: THelloRetryCookie;
  LMinted, LOutHash, LOutSid: TBytes;
  LSuite, LGroup: UInt16;
begin
  LCookie := THelloRetryCookie.Create(Crypto, CookieSecret);
  try
    LMinted := LCookie.Mint(DecodeHex(StringOfChar('5', 64)),
      TCipherSuites13.Aes128GcmSha256, TNamedGroupCatalog.Secp256r1,
      DecodeHex(StringOfChar('a', 8)));
    // flip the last MAC byte
    LMinted[System.Length(LMinted) - 1] :=
      Byte(LMinted[System.Length(LMinted) - 1] xor $01);
    CheckFalse(LCookie.TryOpen(LMinted, LOutHash, LSuite, LGroup, LOutSid),
      'a tampered cookie MAC does not verify');
  finally
    LCookie.Free;
  end;
end;

procedure TTestHelloRetryRequest.TestClientHandlesHelloRetryRequestEmitsSecondClientHello;
var
  LClient: IHandshakeMachine;
  LHrr, LCookie: TBytes;
  LCh2: TArray<TBytes>;
  LHello: TTlsClientHello;
  LCodec: IExtensionBlockCodec;
  LContext: TExtensionContext;
begin
  LClient := NewRetryClient;
  LCookie := DecodeHex('a1b2c3d4e5f6');
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256,
    LCookie, DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13);
  LCh2 := AllSendHandshake(LClient.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(LHrr)));
  CheckEquals(1, System.Length(LCh2), 'the client resends a single ClientHello');

  // the second ClientHello key-shares the requested group and echoes the cookie
  LHello := THandshakeMessages.DecodeClientHello(TSupportHandshakeDecoder.HandshakeMessage(LCh2[0]).Body);
  LCodec := TExtensionBlockCodec.Create(TCoreExtensions.CreateDefaultRegistry)
    as IExtensionBlockCodec;
  LContext := TExtensionContext.Create;
  try
    LCodec.ConsumeBlock(LContext, TTlsExtensionContextKind.ClientHello,
      LHello.Extensions);
    CheckEquals(1, System.Length(LContext.ClientKeyShares), 'one key_share offered');
    CheckEquals(TNamedGroupCatalog.Secp256r1, LContext.ClientKeyShares[0].Group,
      'the key_share is for the requested group');
    CheckEqualBytes('the cookie is echoed verbatim', LCookie, LContext.Cookie);
  finally
    LContext.Free;
  end;
end;

function TTestHelloRetryRequest.RetryHello(ACookieLength: Int32;
  out AAlert: TTlsAlertDescription): TBytes;
var
  LClient: IHandshakeMachine;
  LEffects: TArray<THandshakeEffect>;
  LCookie: TBytes;
begin
  LClient := NewRetryClient;
  System.SetLength(LCookie, ACookieLength);
  LEffects := LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256, LCookie,
    DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13)));
  Result := nil;
  if not FailAlertOf(LEffects, AAlert) then
    Result := AllSendHandshake(LEffects)[0];
end;

function TTestHelloRetryRequest.CookieRoom: Int32;
var
  LAlert: TTlsAlertDescription;
begin
  // the message body our own reader accepts, less what a one-byte cookie leaves of it
  Result := DefaultMaxHandshakeMessageLength -
    (System.Length(RetryHello(1, LAlert)) - HandshakeHeaderLength) + 1;
end;

procedure TTestHelloRetryRequest.TestLargestCookieThatFitsIsDecodedByTheReader;
var
  LAlert: TTlsAlertDescription;
  LReader: THandshakeMessageReader;
  LMessage: TTlsHandshakeMessage;
  LHello: TTlsClientHello;
  LWire: TBytes;
begin
  LWire := RetryHello(CookieRoom, LAlert);
  CheckTrue(LWire <> nil, 'the largest cookie is echoed');
  LReader := THandshakeMessageReader.Create;
  try
    LReader.Append(LWire, 0, System.Length(LWire));
    CheckTrue(LReader.NextMessage(LMessage), 'our own reader accepts the whole message');
    LHello := THandshakeMessages.DecodeClientHello(LMessage.Body);
    CheckTrue(System.Length(LHello.Extensions) > CookieRoom, 'and decodes it with the cookie');
  finally
    LReader.Free;
  end;
end;

procedure TTestHelloRetryRequest.TestCookieOneByteBeyondTheRoomAborts;
var
  LAlert: TTlsAlertDescription;
begin
  CheckTrue(RetryHello(CookieRoom + 1, LAlert) = nil, 'one byte more aborts the retry');
  CheckTrue(LAlert = TTlsAlertDescription.InternalError, 'with internal_error');
end;

procedure TTestHelloRetryRequest.TestClientAbortsWhenTheEchoedCookieOverflowsTheSecondClientHello;
var
  LClient: IHandshakeMachine;
  LHrr, LCookie: TBytes;
  LAlert: TTlsAlertDescription;
begin
  // a foreign server picks the cookie's size; the retry echoes it verbatim beside the other extensions
  LClient := NewRetryClient;
  System.SetLength(LCookie, 65446);
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256,
    LCookie, DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert),
    'the retry aborts instead of raising out of the encoder');
  CheckTrue(LAlert = TTlsAlertDescription.InternalError, 'with internal_error');
end;

procedure TTestHelloRetryRequest.TestClientRejectsSecondHelloRetryRequest;
var
  LClient: IHandshakeMachine;
  LHrr: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewRetryClient;
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13);
  // the first retry is accepted; a second HelloRetryRequest is fatal
  CheckFalse(FailAlertOf(LClient.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert), 'the first retry is accepted');
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert),
    'a second HelloRetryRequest aborts');
  CheckTrue(LAlert = TTlsAlertDescription.UnexpectedMessage,
    'a second HelloRetryRequest is unexpected_message');
end;

procedure TTestHelloRetryRequest.TestSecondHelloRetryRequestSaysWhy;
var
  LClient: IHandshakeMachine;
  LHrr: TBytes;
  LEffects: TArray<THandshakeEffect>;
  LEffect: THandshakeEffect;
  LReason: string;
begin
  LClient := NewRetryClient;
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13);
  LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr));
  LEffects := LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr));
  LReason := '';
  for LEffect in LEffects do
    if LEffect.Kind = THandshakeEffectKind.Fail then
      LReason := LEffect.Reason;
  CheckEquals('the server sent a second HelloRetryRequest', LReason,
    'the abort names the repeated HelloRetryRequest');
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetryWithBadLegacyVersion;
var
  LClient: IHandshakeMachine;
  LHrr: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewRetryClient;
  // a well-formed HRR for an offered group, then its legacy_version (framed bytes 4..5) patched
  // from 0x0303 to a bogus value: the client rejects it like any ServerHello (RFC 9846 4.2.3)
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13);
  LHrr[4] := $03;
  LHrr[5] := $05;
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert),
    'a HelloRetryRequest with a bad legacy_version aborts');
  CheckTrue(LAlert = TTlsAlertDescription.ProtocolVersion,
    'a bad HRR legacy_version is protocol_version');
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetryWithTls12Suite;
var
  LClient: IHandshakeMachine;
  LHrr: TBytes;
  LAlert: TTlsAlertDescription;
begin
  // a dual-version client offered the 1.2 suite, but a 1.3 HelloRetryRequest may not pin it
  LClient := NewRetryClient(True);
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites12.EcdheRsaAes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert),
    'a HelloRetryRequest selecting a TLS 1.2 suite aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'a TLS 1.2 suite in a HelloRetryRequest is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetryUnofferedGroup;
var
  LClient: IHandshakeMachine;
  LHrr: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewRetryClient;
  // secp384r1 was never advertised in supported_groups
  LHrr := BuildHrr(TNamedGroupCatalog.Secp384r1, TCipherSuites13.Aes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert),
    'a HelloRetryRequest for an unoffered group aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'an unoffered retry group is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetryWithoutSupportedVersions;
var
  LClient: IHandshakeMachine;
  LHrr: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewRetryClient;
  // a HelloRetryRequest is a TLS 1.3 message: one lacking supported_versions did not select 1.3
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), 0);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert),
    'a HelloRetryRequest without supported_versions aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'a HelloRetryRequest that does not select TLS 1.3 is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetrySelectingTls12;
var
  LClient: IHandshakeMachine;
  LHrr: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewRetryClient;
  LHrr := BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls12);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LHrr)), LAlert),
    'a HelloRetryRequest selecting TLS 1.2 aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'a HelloRetryRequest selecting a non-1.3 version is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetryWithGroupZero;
var
  LClient: IHandshakeMachine;
  LHello: TTlsServerHello;
  LVec: TExtensionVector;
  LAlert: TTlsAlertDescription;
  LEffects: TArray<THandshakeEffect>;
  LEffect: THandshakeEffect;
begin
  LClient := NewRetryClient;
  // a present key_share naming group 0 plus a cookie: the cookie alone would otherwise make it a
  // plain retry
  LHello.Random := THelloRetryRequest.SentinelRandom;
  LHello.LegacySessionIdEcho := DecodeHex(StringOfChar('3', 64));
  LHello.CipherSuite := TCipherSuites13.Aes128GcmSha256;
  LVec := TExtensionVector.Empty;
  LVec.Append(TExtensionEntry.Create(TExtensionTypes.SupportedVersions, DecodeHex('0304')));
  LVec.Append(TExtensionEntry.Create(TExtensionTypes.KeyShare, DecodeHex('0000')));
  LVec.Append(TExtensionEntry.Create(TExtensionTypes.Cookie, DecodeHex('0003a1b2c3')));
  LHello.Extensions := LVec.Encode;
  LEffects := LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    THandshakeFraming.Frame(TTlsHandshakeType.ServerHello,
      THandshakeMessages.EncodeServerHello(LHello))));
  CheckTrue(FailAlertOf(LEffects, LAlert), 'a HelloRetryRequest key_share naming group 0 aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'a retry key_share naming group 0 is illegal_parameter');
  for LEffect in LEffects do
    if LEffect.Kind = THandshakeEffectKind.Fail then
      CheckTrue(Pos('selects group 0', LEffect.Reason) > 0,
        'the group-0 check refused it: ' + LEffect.Reason);
end;

procedure TTestHelloRetryRequest.TestServerRejectsSecondClientHelloWithoutCookie;
var
  LServer: IHandshakeMachine;
  LCh2: TBytes;
  LAlert: TTlsAlertDescription;
begin
  // drive the server to expect a second ClientHello, then send one lacking the cookie
  LServer := NewSecp256r1Server(nil);
  LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1')));
  LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1, DecodeHex(StringOfChar('4', 130)),
    nil, DecodeHex(''), 0, 'server');
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a second ClientHello without a cookie aborts');
  CheckTrue(LAlert = TTlsAlertDescription.MissingExtension,
    'a missing cookie is missing_extension');
end;

procedure TTestHelloRetryRequest.TestServerRejectsTamperedCookie;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LServer := NewSecp256r1Server(nil);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  // echo the minted cookie back, but with a flipped byte
  LCookie := CookieFromHrr(LHrr);
  LCookie[System.Length(LCookie) - 1] :=
    Byte(LCookie[System.Length(LCookie) - 1] xor $01);
  LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1,
    DecodeHex(StringOfChar('4', 130)), LCookie, DecodeHex(''), 0, 'server');
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a tampered cookie aborts');
  CheckTrue(LAlert = TTlsAlertDescription.DecryptError,
    'a tampered cookie is decrypt_error');
end;

procedure TTestHelloRetryRequest.TestServerRejectsCookieMintedForAnotherFirstClientHello;
var
  LServerA, LServerB: IHandshakeMachine;
  LHrr, LCookie, LCh1B, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  // two connections share the cookie secret; B's first ClientHello differs from A's only in its
  // random. A's cookie is valid under the secret and matches B's suite, group and session id, but
  // it binds A's first hello, so B must refuse it
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServerA := NewSecp256r1Server(nil);
  LHrr := AllSendHandshake(LServerA.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, DecodeHex(''),
    TCipherSuites13.Aes128GcmSha256, 'server');
  // control: the cookie on the connection that minted it proceeds to a ServerHello, so the refusal
  // below is the first-hello binding and not an earlier suite, group or session-id check
  CheckTrue(System.Length(AllSendHandshake(LServerA.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(LCh2)))) > 0,
    'the cookie is accepted on the connection that minted it');
  LCh1B := System.Copy(Vec('client_hello_1'));
  LCh1B[10] := Byte(LCh1B[10] xor $01); // inside ClientHello.random
  LServerB := NewSecp256r1Server(nil);
  LServerB.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh1B));
  CheckTrue(FailAlertOf(LServerB.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a cookie minted for another first ClientHello aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'it is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestServerRejectsUnexpectedMessageDuringRetryWait;
var
  LServer: IHandshakeMachine;
  LAlert: TTlsAlertDescription;
begin
  // after emitting a HelloRetryRequest the server waits for the second ClientHello;
  // any other message (here a Finished) is unexpected (RFC 9846 6.2 / 4.2.4)
  LServer := NewSecp256r1Server(nil);
  LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1')));
  CheckTrue(FailAlertOf(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(DecodeHex('140000200000000000000000000000000000000000000000000000000000000000000000'))),
    LAlert), 'a non-ClientHello during the retry wait aborts');
  CheckTrue(LAlert = TTlsAlertDescription.UnexpectedMessage,
    'it is unexpected_message');
end;

procedure TTestHelloRetryRequest.TestServerRejectsRetryClientHelloThatChangesSuite;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  // a valid P-256 share, so the retry reaches suite negotiation rather than aborting on the share:
  // a server without the pin would emit a ServerHello, which is what makes this test discriminate
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);

  // the server selects AES-128-GCM from ClientHello1 and names it in the HelloRetryRequest; a
  // retry that offers a different suite (here ChaCha20-Poly1305, same SHA-256 hash) must abort
  // rather than re-negotiate (RFC 9846 4.2.4)
  LServer := NewSecp256r1Server(nil);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, DecodeHex(''),
    TCipherSuites13.ChaCha20Poly1305Sha256, 'server');
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a retry ClientHello that changes the cipher suite aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'a changed retry suite is illegal_parameter');

  // positive control: the same retry keeping the selected suite proceeds to a ServerHello, proving
  // the pin does not trip on a conformant retry
  LServer := NewSecp256r1Server(nil);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, DecodeHex(''),
    TCipherSuites13.Aes128GcmSha256, 'server');
  CheckTrue(System.Length(AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(LCh2)))) > 0,
    'a conformant retry that keeps the suite proceeds to a ServerHello');
end;

function TTestHelloRetryRequest.RetryVerdictForLegacyVersion(ALegacyVersion: UInt16;
  out AAlert: TTlsAlertDescription): Boolean;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
begin
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, DecodeHex(''),
    TCipherSuites13.Aes128GcmSha256, 'server');
  // legacy_version follows the 4-byte handshake header
  LCh2[4] := Byte(ALegacyVersion shr 8);
  LCh2[5] := Byte(ALegacyVersion);
  Result := FailAlertOf(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(LCh2)), AAlert);
end;

procedure TTestHelloRetryRequest.TestServerAcceptsRetryClientHelloWithLegacyVersion0303;
var
  LAlert: TTlsAlertDescription;
begin
  CheckFalse(RetryVerdictForLegacyVersion(TlsWireVersionTls12, LAlert),
    'a retry ClientHello keeping legacy_version 0x0303 proceeds');
end;

procedure TTestHelloRetryRequest.TestServerRejectsRetryClientHelloWithLegacyVersion0304;
var
  LAlert: TTlsAlertDescription;
begin
  CheckTrue(RetryVerdictForLegacyVersion(TlsWireVersionTls13, LAlert),
    'a retry ClientHello with legacy_version 0x0304 aborts');
  CheckTrue(LAlert = TTlsAlertDescription.ProtocolVersion,
    'it is protocol_version (RFC 9846 4.2.2)');
end;

procedure TTestHelloRetryRequest.TestServerRejectsRetryClientHelloWithLegacyVersion0000;
var
  LAlert: TTlsAlertDescription;
  LZero: UInt16;
begin
  LZero := 0;
  CheckTrue(RetryVerdictForLegacyVersion(LZero, LAlert),
    'a retry ClientHello with legacy_version 0x0000 aborts');
  CheckTrue(LAlert = TTlsAlertDescription.ProtocolVersion, 'it is protocol_version');
end;

procedure TTestHelloRetryRequest.TestServerRejectsFirstClientHelloWithLegacyVersion0302;
var
  LServer: IHandshakeMachine;
  LCh1: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LCh1 := System.Copy(Vec('client_hello_1'));
  LCh1[4] := $03;
  LCh1[5] := $02;
  LServer := NewSecp256r1Server(nil);
  CheckTrue(FailAlertOf(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(LCh1)), LAlert),
    'a first ClientHello with legacy_version 0x0302 aborts');
  CheckTrue(LAlert = TTlsAlertDescription.ProtocolVersion, 'it is protocol_version');
end;

procedure TTestHelloRetryRequest.TestServerRejectsRetryClientHelloThatChangesServerName;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
  LI: Int32;
const
  Names: array [0 .. 2] of string = ('other.example', '', 'server');
begin
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  // the first hello names "server"; a retry that renames the host, or drops the name, must abort
  // (RFC 9846 4.2.2), else the host check made on the first hello (ticket scope) is bypassed.
  // The last case keeps the name: the positive control that a conformant retry proceeds.
  for LI := Low(Names) to High(Names) do
  begin
    LServer := NewSecp256r1Server(nil);
    LHrr := AllSendHandshake(LServer.ProcessMessage(
      TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
    LCookie := CookieFromHrr(LHrr);
    LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, DecodeHex(''), 0,
      Names[LI]);
    if Names[LI] = 'server' then
      CheckTrue(System.Length(AllSendHandshake(LServer.ProcessMessage(
        TSupportHandshakeDecoder.HandshakeMessage(LCh2)))) > 0,
        'a retry that keeps the server_name proceeds to a ServerHello')
    else
    begin
      CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
        Format('a retry with server_name "%s" aborts', [Names[LI]]));
      CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
        'a changed retry server_name is illegal_parameter');
    end;
  end;
end;

procedure TTestHelloRetryRequest.TestServerRejectsRetryClientHelloThatChangesSessionId;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  // the retry ClientHello must resend CH1 unchanged except for the permitted fields; a changed
  // legacy_session_id is illegal_parameter (RFC 9846 4.2.2). ClientHello1 (the vector) carried an
  // empty session id, which the cookie binds; CH2 here sends a 32-byte one.
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie,
    DecodeHex(StringOfChar('a', 64)), TCipherSuites13.Aes128GcmSha256, 'server');
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a retry that changes legacy_session_id aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'a changed retry session id is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestServerRejectsInnerEchInRetryClientHello;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
  LEffects: TArray<THandshakeEffect>;
  LEffect: THandshakeEffect;
  LReason: string;
begin
  // an inner-type ech is a decrypted ClientHelloInner, which only a split-mode backend may see
  // (RFC 9849 sec. 7); the retry ClientHello is held to the same rule as the first
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := WithInnerEch(BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, nil,
    TCipherSuites13.Aes128GcmSha256, 'server'));
  LEffects := LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2));
  CheckTrue(FailAlertOf(LEffects, LAlert), 'an inner-type ech in the retry ClientHello aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter,
    'it is illegal_parameter');
  LReason := '';
  for LEffect in LEffects do
    if LEffect.Kind = THandshakeEffectKind.Fail then
      LReason := LEffect.Reason;
  // the role gate, not the retry-added-marker check, which would also raise illegal_parameter
  CheckTrue(Pos('not deployed as a split-mode backend', LReason) > 0,
    'the retry is refused by the role gate; got: ' + LReason);
end;

procedure TTestHelloRetryRequest.TestBackendServerAcceptsInnerEchInRetryClientHello;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LEffects: TArray<THandshakeEffect>;
  LAlert: TTlsAlertDescription;
begin
  // a keyless split-mode backend takes the forwarded inner hello on both flights: after the
  // HelloRetryRequest the retry's inner-type ech is accepted and the handshake continues
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil, TEchServerPolicy.Backend);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(WithInnerEch(Vec('client_hello_1')))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := WithInnerEch(WithRandomOf(BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare,
    LCookie, nil, TCipherSuites13.Aes128GcmSha256, 'server'), Vec('client_hello_1')));
  LEffects := LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2));
  CheckFalse(FailAlertOf(LEffects, LAlert),
    'a backend server does not abort an inner-type ech in the retry ClientHello');
  CheckTrue(System.Length(AllSendHandshake(LEffects)) > 0,
    'the backend answers the retry ClientHello with a ServerHello flight');
end;

procedure TTestHelloRetryRequest.TestBackendServerRejectsOuterEchInRetryClientHello;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  // a backend takes only the forwarded inner hello on the retry flight too: an outer-type ech
  // aborts with illegal_parameter (RFC 9849 sec. 7)
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil, TEchServerPolicy.Backend);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(WithInnerEch(Vec('client_hello_1')))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := WithOuterEch(BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, nil,
    TCipherSuites13.Aes128GcmSha256, 'server'));
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'an outer-type ech in the retry ClientHello aborts at a backend');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter, 'it is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestBackendServerRejectsRetryClientHelloWithAChangedRandom;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  // the backend confirmed CH1's inner, and ClientHelloInner.random must not change across the retry
  // (RFC 9846 4.2.2): BuildClientHello2's zero random differs from the first hello's
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil, TEchServerPolicy.Backend);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(WithInnerEch(Vec('client_hello_1')))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := WithInnerEch(BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, nil,
    TCipherSuites13.Aes128GcmSha256, 'server'));
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a retry with a different inner random aborts at a backend');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter, 'it is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestBackendServerRejectsRetryClientHelloWithoutTheInnerMarker;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  // the backend confirmed CH1's inner in the HelloRetryRequest, so a retry that drops the inner
  // marker must not be confirmed again
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil, TEchServerPolicy.Backend);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(WithInnerEch(Vec('client_hello_1')))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := WithRandomOf(BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare, LCookie, nil,
    TCipherSuites13.Aes128GcmSha256, 'server'), Vec('client_hello_1'));
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a retry without the inner marker aborts at a backend');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter, 'it is illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestBackendServerRejectsRetryClientHelloThatAddsTheInnerMarker;
var
  LServer: IHandshakeMachine;
  LHrr, LCookie, LCh2, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  // the first hello carried no ech, so the retry may not add one (RFC 9846 4.2.2)
  TNamedGroups.CreateNistEcdh(Crypto, 'secp256r1').GenerateKeyPair(LPriv, LShare);
  LServer := NewSecp256r1Server(nil, TEchServerPolicy.Backend);
  LHrr := AllSendHandshake(LServer.ProcessMessage(
    TSupportHandshakeDecoder.HandshakeMessage(Vec('client_hello_1'))))[0];
  LCookie := CookieFromHrr(LHrr);
  LCh2 := WithInnerEch(WithRandomOf(BuildClientHello2(TNamedGroupCatalog.Secp256r1, LShare,
    LCookie, nil, TCipherSuites13.Aes128GcmSha256, 'server'), Vec('client_hello_1')));
  CheckTrue(FailAlertOf(LServer.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(LCh2)), LAlert),
    'a retry that adds the inner marker aborts at a backend');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter, 'it is illegal_parameter');
end;

function TTestHelloRetryRequest.ShareParams(const AOffered: TArray<UInt16>; ALead: UInt16;
  AGrease: Boolean; const AGroups: INamedGroupRegistry;
  const ACache: ISessionCache): TClientHandshakeParams;
var
  LParams: TClientHandshakeParams;
begin
  LParams := Default(TClientHandshakeParams);
  LParams.Clock := TSystemClock.Create;
  LParams.Crypto := Crypto;
  LParams.Inspector := Pkix.Certificates;
  CheckTrue(AGroups.TryGet(ALead, LParams.Group), 'the lead group is registered');
  LParams.GroupCode := ALead;
  LParams.OfferedGroups := AOffered;
  LParams.GroupRegistry := AGroups;
  LParams.Grease := AGrease;
  LParams.SessionCache := ACache;
  LParams.CipherSuites := TCipherSuiteRegistry.CreateDefault(Crypto);
  LParams.ExtensionRegistry := TCoreExtensions.CreateDefaultRegistry;
  LParams.OfferedSuites := TArray<UInt16>.Create(TCipherSuites13.Aes128GcmSha256);
  LParams.OfferedSchemes := TArray<UInt16>.Create(TSignatureSchemes.EcdsaSecp256r1Sha256);
  LParams.ClientRandom := DecodeHex(StringOfChar('1', 64));
  LParams.LegacySessionId := DecodeHex(StringOfChar('3', 64));
  Result := LParams;
end;

function TTestHelloRetryRequest.NewShareClient(const AOffered: TArray<UInt16>; ALead: UInt16;
  AGrease: Boolean; const AGroups: INamedGroupRegistry; const ACache: ISessionCache;
  out AHello: TBytes): IHandshakeMachine;
var
  LParams: TClientHandshakeParams;
begin
  LParams := ShareParams(AOffered, ALead, AGrease, AGroups, ACache);
  Result := TTls13ClientStateMachine.Create(LParams);
  AHello := AllSendHandshake(Result.Start)[0];
end;

function TTestHelloRetryRequest.NewHybridLeadClient(AGrease: Boolean;
  const ACache: ISessionCache; out AHello: TBytes): IHandshakeMachine;
begin
  Result := NewShareClient(TArray<UInt16>.Create(TNamedGroupCatalog.X25519MlKem768,
    TNamedGroupCatalog.SecP256r1MlKem768, TNamedGroupCatalog.X25519,
    TNamedGroupCatalog.Secp256r1), TNamedGroupCatalog.X25519MlKem768, AGrease,
    TNamedGroups.CreateDefaultRegistry(Crypto), ACache, AHello);
end;

function TTestHelloRetryRequest.KeyShareExtensionBytes(const AFramedHello: TBytes): TBytes;
var
  LEntry: TExtensionEntry;
begin
  CheckTrue(TExtensionVector.Parse(THandshakeMessages.DecodeClientHello(
    TSupportHandshakeDecoder.HandshakeMessage(AFramedHello).Body).Extensions)
    .TryFind(TExtensionTypes.KeyShare, LEntry), 'the hello carries key_share');
  Result := LEntry.Data;
end;

function TTestHelloRetryRequest.ServerHelloSelecting(AGroup: UInt16;
  const AShare: TBytes): TBytes;
var
  LCodec: IExtensionBlockCodec;
  LContext: TExtensionContext;
  LHello: TTlsServerHello;
begin
  LCodec := TExtensionBlockCodec.Create(TCoreExtensions.CreateDefaultRegistry);
  LContext := TExtensionContext.Create;
  try
    LContext.SelectedVersion := TlsWireVersionTls13;
    LContext.SelectedKeyShare.Group := AGroup;
    LContext.SelectedKeyShare.KeyExchange := AShare;
    LHello := Default(TTlsServerHello);
    LHello.Random := DecodeHex(StringOfChar('2', 64));
    LHello.LegacySessionIdEcho := DecodeHex(StringOfChar('3', 64));
    LHello.CipherSuite := TCipherSuites13.Aes128GcmSha256;
    LHello.Extensions := LCodec.ProduceBlock(LContext, TTlsExtensionContextKind.ServerHello);
  finally
    LContext.Free;
  end;
  Result := THandshakeFraming.Frame(TTlsHandshakeType.ServerHello,
    THandshakeMessages.EncodeServerHello(LHello));
end;

function TTestHelloRetryRequest.TrackedGroups(const AReleased: TStrings;
  const AHybridSecret, AClassicalShare: TBytes): INamedGroupRegistry;
var
  LShare, LShared: TBytes;
begin
  LShare := Filled($AB, 32);
  LShared := Filled($CD, 32);
  Result := TNamedGroups.CreateRegistry(TArray<INamedGroup>.Create(
    TFixedSecretGroup.Create(TNamedGroupCatalog.X25519MlKem768, TNamedGroupKind.Hybrid,
    LShare, AHybridSecret, AReleased),
    TFixedSecretGroup.Create(TNamedGroupCatalog.X25519, TNamedGroupKind.Ecdhe,
    AClassicalShare, LShared, AReleased),
    TFixedSecretGroup.Create(TNamedGroupCatalog.Secp256r1, TNamedGroupKind.Ecdhe, LShare,
    LShared, AReleased)));
end;

function TTestHelloRetryRequest.NewTrackedClient(const AReleased: TStrings;
  const AHybridSecret: TBytes): IHandshakeMachine;
var
  LHello: TBytes;
begin
  Result := NewShareClient(TArray<UInt16>.Create(TNamedGroupCatalog.X25519MlKem768,
    TNamedGroupCatalog.X25519, TNamedGroupCatalog.Secp256r1),
    TNamedGroupCatalog.X25519MlKem768, False,
    TrackedGroups(AReleased, AHybridSecret, Filled($AB, 32)), nil, LHello);
end;

procedure TTestHelloRetryRequest.TestHybridLeadSendsGreaseHybridAndClassicalShares;
var
  LHello: TBytes;
begin
  NewHybridLeadClient(True, nil, LHello);
  CheckEquals('G,4588,29', TSupportHandshakeDecoder.KeyShareGroups(LHello),
    'GREASE, the hybrid, then X25519');
end;

procedure TTestHelloRetryRequest.TestHybridLeadWithoutGreaseSendsTwoShares;
var
  LHello: TBytes;
begin
  NewHybridLeadClient(False, nil, LHello);
  CheckEquals('4588,29', TSupportHandshakeDecoder.KeyShareGroups(LHello), 'the hybrid, then X25519');
end;

procedure TTestHelloRetryRequest.TestClassicalShareKeyIsIndependentOfTheHybridLeg;
var
  LHello: TBytes;
  LShares: TArray<TTlsKeyShareEntry>;
begin
  NewHybridLeadClient(False, nil, LHello);
  LShares := TSupportHandshakeDecoder.KeyShares(LHello);
  CheckEquals(1216, System.Length(LShares[0].KeyExchange), 'the hybrid share');
  CheckEquals(32, System.Length(LShares[1].KeyExchange), 'the X25519 share');
  // the hybrid is the ML-KEM encapsulation key (1184 bytes) then its X25519 public key
  CheckFalse(TArrayUtilities.AreEqual(System.Copy(LShares[0].KeyExchange, 1184, 32),
    LShares[1].KeyExchange), 'the two X25519 keys differ (RFC 9846 4.3.8)');
end;

procedure TTestHelloRetryRequest.TestClassicalLeadSendsOneShare;
var
  LHello: TBytes;
begin
  NewShareClient(TArray<UInt16>.Create(TNamedGroupCatalog.X25519,
    TNamedGroupCatalog.X25519MlKem768, TNamedGroupCatalog.Secp256r1), TNamedGroupCatalog.X25519,
    False, TNamedGroups.CreateDefaultRegistry(Crypto), nil, LHello);
  CheckEquals('29', TSupportHandshakeDecoder.KeyShareGroups(LHello),
    'a classical lead adds no second share');
end;

procedure TTestHelloRetryRequest.TestHybridOnlyOfferSendsOneShare;
var
  LHello: TBytes;
begin
  NewShareClient(TArray<UInt16>.Create(TNamedGroupCatalog.X25519MlKem768),
    TNamedGroupCatalog.X25519MlKem768, False, TNamedGroups.CreateDefaultRegistry(Crypto), nil,
    LHello);
  CheckEquals('4588', TSupportHandshakeDecoder.KeyShareGroups(LHello), 'no classical group is offered');
end;

procedure TTestHelloRetryRequest.TestClassicalShareIsTheFirstOfferedClassicalGroup;
var
  LHello: TBytes;
begin
  // the lead's own classical component (secp256r1) is offered after X25519
  NewShareClient(TArray<UInt16>.Create(TNamedGroupCatalog.SecP256r1MlKem768,
    TNamedGroupCatalog.X25519, TNamedGroupCatalog.Secp256r1),
    TNamedGroupCatalog.SecP256r1MlKem768, False, TNamedGroups.CreateDefaultRegistry(Crypto), nil,
    LHello);
  CheckEquals('4587,29', TSupportHandshakeDecoder.KeyShareGroups(LHello),
    'the client''s own order picks the classical share');
end;

procedure TTestHelloRetryRequest.TestHintNamingTheClassicalShareKeepsBothShares;
var
  LCache: ISessionCache;
  LHello: TBytes;
begin
  LCache := TMockSessionCache.Create;
  LCache.SetKxHint('', '', TNamedGroupCatalog.X25519);
  NewHybridLeadClient(False, LCache, LHello);
  CheckEquals('4588,29', TSupportHandshakeDecoder.KeyShareGroups(LHello),
    'the hybrid share is not dropped');
end;

procedure TTestHelloRetryRequest.TestHintNamingAnotherClassicalGroupLeadsWithItAlone;
var
  LCache: ISessionCache;
  LHello: TBytes;
begin
  LCache := TMockSessionCache.Create;
  LCache.SetKxHint('', '', TNamedGroupCatalog.Secp256r1);
  NewHybridLeadClient(False, LCache, LHello);
  CheckEquals('23', TSupportHandshakeDecoder.KeyShareGroups(LHello),
    'a hint outside the default shares leads alone');
end;

procedure TTestHelloRetryRequest.TestHybridHintOnAClassicalLeadAddsTheClassicalShareInOfferOrder;
var
  LCache: ISessionCache;
  LHello: TBytes;
begin
  LCache := TMockSessionCache.Create;
  LCache.SetKxHint('', '', TNamedGroupCatalog.X25519MlKem768);
  NewShareClient(TArray<UInt16>.Create(TNamedGroupCatalog.X25519,
    TNamedGroupCatalog.X25519MlKem768, TNamedGroupCatalog.Secp256r1), TNamedGroupCatalog.X25519,
    False, TNamedGroups.CreateDefaultRegistry(Crypto), LCache, LHello);
  CheckEquals('29,4588', TSupportHandshakeDecoder.KeyShareGroups(LHello),
    'the hinted hybrid and X25519, in offer order');
end;

procedure TTestHelloRetryRequest.TestServerSelectingTheClassicalShareSetsTheHint;
var
  LCache: ISessionCache;
  LClient: IHandshakeMachine;
  LHello, LShare: TBytes;
  LPriv: IKeyExchangePrivateKey;
  LAlert: TTlsAlertDescription;
begin
  LCache := TMockSessionCache.Create;
  LClient := NewHybridLeadClient(False, LCache, LHello);
  TNamedGroups.CreateX25519(Crypto).GenerateKeyPair(LPriv, LShare);
  CheckFalse(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    ServerHelloSelecting(TNamedGroupCatalog.X25519, LShare))), LAlert),
    'the ServerHello selecting the classical share is accepted');
  CheckEquals(TNamedGroupCatalog.X25519, LCache.KxHint('', ''), 'the hint is the selected group');
end;

procedure TTestHelloRetryRequest.CheckUnsharedGroupRefused(const AClient: IHandshakeMachine;
  AGroup: UInt16);
var
  LEffects: TArray<THandshakeEffect>;
  LEffect: THandshakeEffect;
  LAlert: TTlsAlertDescription;
  LReason: string;
begin
  LEffects := AClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    ServerHelloSelecting(AGroup, Filled($AB, 32))));
  CheckTrue(FailAlertOf(LEffects, LAlert), 'it aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter, 'with illegal_parameter');
  LReason := '';
  for LEffect in LEffects do
    if LEffect.Kind = THandshakeEffectKind.Fail then
      LReason := LEffect.Reason;
  CheckEquals(SUnofferedGroup, LReason, 'the group is refused, not the share');
end;

procedure TTestHelloRetryRequest.TestClientRejectsServerHelloSelectingAnUnsharedGroup;
var
  LHello: TBytes;
begin
  // secp256r1 is offered but has no key_share
  CheckUnsharedGroupRefused(NewHybridLeadClient(False, nil, LHello),
    TNamedGroupCatalog.Secp256r1);
end;

procedure TTestHelloRetryRequest.TestClientRejectsServerHelloSelectingTheGreaseGroup;
var
  LClient: IHandshakeMachine;
  LHello: TBytes;
begin
  LClient := NewHybridLeadClient(True, nil, LHello);
  CheckUnsharedGroupRefused(LClient, TSupportHandshakeDecoder.KeyShares(LHello)[0].Group);
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetryNamingTheClassicalShare;
var
  LClient: IHandshakeMachine;
  LHello: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewHybridLeadClient(False, nil, LHello);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    BuildHrr(TNamedGroupCatalog.X25519, TCipherSuites13.Aes128GcmSha256, nil,
    DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13))), LAlert), 'it aborts');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter, 'with illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestClientRejectsHelloRetryNamingTheHybridShare;
var
  LClient: IHandshakeMachine;
  LHello: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewHybridLeadClient(False, nil, LHello);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    BuildHrr(TNamedGroupCatalog.X25519MlKem768, TCipherSuites13.Aes128GcmSha256,
    DecodeHex('a1b2c3'), DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13))), LAlert),
    'it aborts, a cookie notwithstanding');
  CheckTrue(LAlert = TTlsAlertDescription.IllegalParameter, 'with illegal_parameter');
end;

procedure TTestHelloRetryRequest.TestGroupRetrySendsTheRequestedShareAlone;
var
  LClient: IHandshakeMachine;
  LHello: TBytes;
begin
  LClient := NewHybridLeadClient(True, nil, LHello);
  LHello := AllSendHandshake(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256, nil,
    DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13))))[0];
  CheckEquals('23', TSupportHandshakeDecoder.KeyShareGroups(LHello),
    'exactly the requested share, with no GREASE');
end;

procedure TTestHelloRetryRequest.TestServerHelloAfterAGroupRetryCannotSelectTheDroppedShare;
var
  LClient: IHandshakeMachine;
  LHello: TBytes;
  LAlert: TTlsAlertDescription;
begin
  LClient := NewHybridLeadClient(False, nil, LHello);
  CheckFalse(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256, nil,
    DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13))), LAlert), 'the retry is accepted');
  CheckUnsharedGroupRefused(LClient, TNamedGroupCatalog.X25519);
end;

procedure TTestHelloRetryRequest.TestCookieOnlyRetryRepeatsTheKeyShares;
var
  LClient: IHandshakeMachine;
  LHello, LRetry: TBytes;
begin
  LClient := NewHybridLeadClient(True, nil, LHello);
  LRetry := AllSendHandshake(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    BuildHrr(0, TCipherSuites13.Aes128GcmSha256, DecodeHex('a1b2c3'),
    DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13))))[0];
  CheckEqualBytes('key_share is unchanged (RFC 9846 4.2.2)', KeyShareExtensionBytes(LHello),
    KeyShareExtensionBytes(LRetry));
end;

procedure TTestHelloRetryRequest.TestSelectingTheLeadReleasesBothKeys;
var
  LReleased: TStringList;
  LClient: IHandshakeMachine;
  LAlert: TTlsAlertDescription;
begin
  LReleased := Own<TStringList>(TStringList.Create);
  LClient := NewTrackedClient(LReleased, Filled($CD, 32));
  CheckEquals(0, LReleased.Count, 'both keys are live until the ServerHello');
  CheckFalse(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    ServerHelloSelecting(TNamedGroupCatalog.X25519MlKem768, Filled($AB, 32)))), LAlert),
    'the ServerHello is accepted');
  CheckTrue(LReleased.IndexOf('29') >= 0, 'the unselected classical key is released');
  CheckTrue(LReleased.IndexOf('4588') >= 0, 'the selected hybrid key is released');
end;

procedure TTestHelloRetryRequest.TestSelectingTheClassicalShareReleasesBothKeys;
var
  LReleased: TStringList;
  LClient: IHandshakeMachine;
  LAlert: TTlsAlertDescription;
begin
  LReleased := Own<TStringList>(TStringList.Create);
  LClient := NewTrackedClient(LReleased, Filled($CD, 32));
  CheckFalse(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    ServerHelloSelecting(TNamedGroupCatalog.X25519, Filled($AB, 32)))), LAlert),
    'the ServerHello is accepted');
  CheckTrue(LReleased.IndexOf('4588') >= 0, 'the unselected hybrid key is released');
  CheckTrue(LReleased.IndexOf('29') >= 0, 'the selected classical key is released');
end;

procedure TTestHelloRetryRequest.TestGroupRetryReleasesBothKeys;
var
  LReleased: TStringList;
  LClient: IHandshakeMachine;
  LAlert: TTlsAlertDescription;
begin
  LReleased := Own<TStringList>(TStringList.Create);
  LClient := NewTrackedClient(LReleased, Filled($CD, 32));
  CheckFalse(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    BuildHrr(TNamedGroupCatalog.Secp256r1, TCipherSuites13.Aes128GcmSha256, nil,
    DecodeHex(StringOfChar('3', 64)), TlsWireVersionTls13))), LAlert), 'the retry is accepted');
  CheckTrue(LReleased.IndexOf('29') >= 0, 'the classical key is released');
  CheckTrue(LReleased.IndexOf('4588') >= 0, 'the hybrid key is released');
  CheckEquals(-1, LReleased.IndexOf('23'), 'the new key is live');
end;

procedure TTestHelloRetryRequest.TestFailedDecapsulationReleasesBothKeys;
var
  LReleased: TStringList;
  LClient: IHandshakeMachine;
  LAlert: TTlsAlertDescription;
begin
  LReleased := Own<TStringList>(TStringList.Create);
  // the hybrid refuses every ciphertext
  LClient := NewTrackedClient(LReleased, nil);
  CheckTrue(FailAlertOf(LClient.ProcessMessage(TSupportHandshakeDecoder.HandshakeMessage(
    ServerHelloSelecting(TNamedGroupCatalog.X25519MlKem768, Filled($AB, 32)))), LAlert),
    'the ServerHello aborts');
  CheckTrue(LReleased.IndexOf('29') >= 0, 'the unselected classical key is released');
  CheckTrue(LReleased.IndexOf('4588') >= 0, 'the selected hybrid key is released');
end;

procedure TTestHelloRetryRequest.TestFailedKeyGenerationReleasesTheKeyAlreadyMade;
var
  LReleased: TStringList;
  LClient: IHandshakeMachine;
  LParams: TClientHandshakeParams;
  LRaised: Boolean;
begin
  LReleased := Own<TStringList>(TStringList.Create);
  // the classical group, generated after the hybrid, makes no key
  LParams := ShareParams(TArray<UInt16>.Create(TNamedGroupCatalog.X25519MlKem768,
    TNamedGroupCatalog.X25519), TNamedGroupCatalog.X25519MlKem768, False,
    TrackedGroups(LReleased, Filled($CD, 32), nil), nil);
  LClient := TTls13ClientStateMachine.Create(LParams);
  LRaised := False;
  try
    LClient.Start;
  except
    on EInvalidOperationTlsLibException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'the failure surfaces');
  CheckEquals('4588', Trim(LReleased.Text), 'the hybrid key is released while the client lives');
end;

initialization

{$IFDEF FPC}
  RegisterTest(TTestHelloRetryRequest);
{$ELSE}
  RegisterTest(TTestHelloRetryRequest.Suite);
{$ENDIF FPC}

end.
