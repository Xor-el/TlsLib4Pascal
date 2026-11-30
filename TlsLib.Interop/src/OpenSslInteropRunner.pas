{ *********************************************************************************** }
{ *                                 TlsLib Library                                  * }
{ *                          Author - Ugochukwu Mmaduekwe                           * }
{ *                  Github Repository <https://github.com/Xor-el>                  * }
{ *                                                                                 * }
{ *  Distributed under the MIT software license, see the accompanying file LICENSE  * }
{ *          or visit http://www.opensource.org/licenses/mit-license.php.           * }
{ * ******************************************************************************* * }

(* &&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&&& *)

unit OpenSslInteropRunner;

{$IFDEF FPC}
{$MODE DELPHI}
{$ENDIF FPC}

interface

uses
  SysUtils,
  Classes,
  TlpICryptoProvider,
  TlpIPkixProvider,
  TlpTlsCredential,
  TlpITrustAnchorStore,
  TlpTrustPolicy,
  TlpNegotiationTypes,
  TlpTlsVersion,
  TlpISession,
  TlpSession,
  TlpSecretBuffer,
  TlpSessionTicketKeys,
  TlpInMemorySessionCache,
  TlpITlsEngine,
  TlpIEch,
  TlpEchConfig,
  TlpInMemoryEchKeyStore,
  InteropSocket,
  InteropEngine,
  SupportProviders,
  InteropCredentials,
  InteropPump,
  InteropUtils;

type
  /// <summary>What a client connection sends and how its exchange must end.</summary>
  TClientExchange = record
    /// <summary>The line sent once the handshake completes.</summary>
    Message: string;
    /// <summary>When set, the read runs until the plaintext holds this text.</summary>
    AwaitLine: string;
    /// <summary>When set, sent once the read succeeds.</summary>
    Reply: string;
    /// <summary>The handshake must abort with ExpectRejectAlert.</summary>
    ExpectReject: Boolean;
    ExpectRejectAlert: Int32;
    /// <summary>The read after the handshake must end with local alert ExpectReadAlert.</summary>
    ExpectRead: Boolean;
    ExpectReadAlert: Int32;
    /// <summary>The named group the handshake must negotiate; 0 leaves it unchecked.</summary>
    ExpectGroup: UInt16;
    /// <summary>The handshake must have answered a HelloRetryRequest.</summary>
    ExpectHrr: Boolean;
    /// <summary>The handshake must have completed without a HelloRetryRequest.</summary>
    ExpectNoHrr: Boolean;
  end;

  /// <summary>
  /// Drives our engine against an openssl s_client / s_server peer over loopback,
  /// for the always-on lighter interop matrix. As the server it presents the EC
  /// P-256 test credential and echoes application data back verbatim; as the client
  /// it trusts a supplied CA/self-signed PEM, sends a line, and verifies the echo.
  /// The peer (openssl) is launched by the matrix script in the opposite role.
  /// </summary>
  TOpenSslInteropRunner = class sealed(TObject)
  strict private
    class function ArgValue(const AName: string; const ADefault: string): string; static;
    /// <summary>True when a bare presence flag (e.g. --request-ocsp) is on the command line.</summary>
    class function HasArg(const AName: string): Boolean; static;
    /// <summary>The TLS 1.2 pre-shared key (RFC 5489) named by --psk (hex secret) and --psk-identity
    /// (text); empty when --psk is absent.</summary>
    class function ReadTls12Psks: TArray<TTls12Psk>; static;
    /// <summary>Maps soft/hard/off to the revocation posture (soft when unrecognised).</summary>
    class function ParsePosture(const ASpec: string): TRevocationPosture; static;
    /// <summary>Maps a comma-separated list of group names (e.g. "X25519,X25519MLKEM768")
    /// to their IANA codepoints; the first is the most-preferred and leads the key_share.</summary>
    class function ParseGroups(const ASpec: string): TArray<UInt16>; static;
    /// <summary>The connection's Encrypted Client Hello outcome as a stable lowercase token
    /// ("accepted", "rejected", ...) the matrix asserts on.</summary>
    class function EchStatusName(AStatus: TEchStatus): string; static;
    class function RunServer(APort: Word; const ACredential: TTlsCredential;
      const AOcspStaple: TBytes; AAcceptCount: Int32;
      const AStek: ISessionTicketKeyManager;
      const AOfferedGroups: TArray<UInt16>;
      const AEchKeyStore: IEchServerKeyStore; AClientAuth: TClientAuthMode;
      const AClientTrust: ITrustAnchorStore): Int32; static;
    class function RunClient(APort: Word; const AHost, ACaPemFile,
      AClientCredFile: string; AConnectionCount: Int32;
      const AOfferedGroups: TArray<UInt16>;
      const AEchConfigList: TBytes; ARequestOcsp, AApplyRevocation: Boolean;
      APosture: TRevocationPosture; const AExchange: TClientExchange): Int32; static;
    /// <summary>One client connection over ASocket; 0 on echoed data or on the expected alert.</summary>
    class function RunOneClient(const ASocket: TInteropSocket;
      const ACryptoProvider: ICryptoProvider; const AOptions: TInteropEngineOptions;
      const AExchange: TClientExchange): Int32; static;
  public
    /// <summary>Parses --role/--port/... and runs one exchange; returns the exit code.</summary>
    class function Run: Int32; static;
  end;

implementation

{ TOpenSslInteropRunner }

class function TOpenSslInteropRunner.ArgValue(const AName: string;
  const ADefault: string): string;
var
  LI: Int32;
begin
  Result := ADefault;
  for LI := 1 to ParamCount - 1 do
    if ParamStr(LI) = AName then
      Exit(ParamStr(LI + 1));
end;

class function TOpenSslInteropRunner.ReadTls12Psks: TArray<TTls12Psk>;
begin
  Result := nil;
  if ArgValue('--psk', '') = '' then
    Exit;
  SetLength(Result, 1);
  Result[0].Identity := BytesOf(ArgValue('--psk-identity', ''));
  Result[0].Secret := TSecretBuffer.From(TInteropUtils.DecodeHex(ArgValue('--psk', '')));
end;

class function TOpenSslInteropRunner.HasArg(const AName: string): Boolean;
var
  LI: Int32;
begin
  Result := False;
  for LI := 1 to ParamCount do
    if ParamStr(LI) = AName then
      Exit(True);
end;

class function TOpenSslInteropRunner.ParsePosture(
  const ASpec: string): TRevocationPosture;
begin
  if SameText(ASpec, 'hard') then
    Result := TRevocationPosture.Hard
  else if SameText(ASpec, 'off') then
    Result := TRevocationPosture.Off
  else
    Result := TRevocationPosture.Soft;
end;

class function TOpenSslInteropRunner.ParseGroups(const ASpec: string): TArray<UInt16>;
var
  LNames: TStringList;
  LI: Int32;
  LCode: UInt16;
begin
  Result := nil;
  if Trim(ASpec) = '' then
    Exit;
  LNames := TStringList.Create;
  try
    LNames.StrictDelimiter := True;
    LNames.Delimiter := ',';
    LNames.DelimitedText := ASpec;
    for LI := 0 to LNames.Count - 1 do
    begin
      if not TNamedGroupCatalog.TryCode(Trim(LNames[LI]), LCode) then
        raise Exception.CreateFmt('unknown group name: %s', [LNames[LI]]);
      SetLength(Result, System.Length(Result) + 1);
      Result[System.High(Result)] := LCode;
    end;
  finally
    LNames.Free;
  end;
end;

class function TOpenSslInteropRunner.EchStatusName(AStatus: TEchStatus): string;
begin
  case AStatus of
    TEchStatus.NotOffered: Result := 'not-offered';
    TEchStatus.Greased: Result := 'greased';
    TEchStatus.Accepted: Result := 'accepted';
    TEchStatus.Rejected: Result := 'rejected';
    TEchStatus.Backend: Result := 'backend';
  else
    Result := 'unknown';
  end;
end;

class function TOpenSslInteropRunner.RunServer(APort: Word;
  const ACredential: TTlsCredential; const AOcspStaple: TBytes;
  AAcceptCount: Int32; const AStek: ISessionTicketKeyManager;
  const AOfferedGroups: TArray<UInt16>;
  const AEchKeyStore: IEchServerKeyStore; AClientAuth: TClientAuthMode;
  const AClientTrust: ITrustAnchorStore): Int32;
var
  LListener: TInteropListener;
  LSocket: TInteropSocket;
  LCrypto: ICryptoProvider;
  LOptions: TInteropEngineOptions;
  LEngine: ITlsEngine;
  LResult: TInteropResult;
  LConn: Int32;
begin
  Result := 1;
  LCrypto := TSupportProviders.Crypto;
  LListener := TInteropListener.Bind('127.0.0.1', APort);
  try
    Writeln('listening on 127.0.0.1:', LListener.Port);
    Flush(Output);
    // accept one connection per exchange; a resumption run (AStek set) accepts several
    // over one shared STEK, so a later connection resumes an earlier one
    for LConn := 1 to AAcceptCount do
    begin
      LSocket := LListener.Accept;
      try
        LOptions := Default(TInteropEngineOptions);
        LOptions.Role := TInteropRole.Server;
        LOptions.HasCredential := True;
        LOptions.Credential := ACredential;
        // a TLS 1.2 PSK server serves PSK clients; it keeps the certificate for the others
        LOptions.Tls12Psks := ReadTls12Psks;
        LOptions.OcspStaple := AOcspStaple;
        LOptions.SessionTicketKeys := AStek;
        LOptions.OfferedGroups := AOfferedGroups;
        LOptions.EchKeyStore := AEchKeyStore;
        LOptions.ClientAuth := AClientAuth;
        LOptions.Trust := AClientTrust;
        LEngine := TInteropEngine.Build(LCrypto, LOptions);

        LResult := TInteropPump.DriveHandshake(LEngine, LSocket);
        if LResult.Status <> TInteropStatus.Ok then
        begin
          Writeln(ErrOutput, 'server handshake failed: ', LResult.Detail);
          Exit(1);
        end;
        Writeln('ech-status: ', EchStatusName(LEngine.ConnectionInfo.EchStatus));
        Writeln('handshake complete; echoing');
        repeat
          LResult := TInteropPump.PumpAppData(LEngine, LSocket);
          if System.Length(LResult.Data) > 0 then
            TInteropPump.WriteAppData(LEngine, LSocket, LResult.Data);
        until LResult.Status <> TInteropStatus.Ok;
        if not (LResult.Status in [TInteropStatus.PeerClosed,
          TInteropStatus.TransportEof]) then
        begin
          Writeln(ErrOutput, 'server ended abnormally: ', LResult.Detail);
          Exit(1);
        end;
      finally
        LSocket.Free;
      end;
    end;
    Result := 0;
  finally
    LListener.Free;
  end;
end;

class function TOpenSslInteropRunner.RunClient(APort: Word; const AHost,
  ACaPemFile, AClientCredFile: string; AConnectionCount: Int32;
  const AOfferedGroups: TArray<UInt16>; const AEchConfigList: TBytes;
  ARequestOcsp, AApplyRevocation: Boolean; APosture: TRevocationPosture;
  const AExchange: TClientExchange): Int32;
var
  LSocket: TInteropSocket;
  LCrypto: ICryptoProvider;
  LPkix: IPkixProvider;
  LOptions: TInteropEngineOptions;
  LCache: ISessionCache;
  LConn: Int32;
begin
  Result := 1;
  LCrypto := TSupportProviders.Crypto;
  LPkix := TSupportProviders.Pkix;
  // one shared cache carries a ticket from an earlier connection so a later one resumes it
  LCache := nil;
  if AConnectionCount > 1 then
    LCache := TInMemorySessionCache.Create as ISessionCache;

  LOptions := Default(TInteropEngineOptions);
  LOptions.Role := TInteropRole.Client;
  LOptions.ServerName := AHost;
  LOptions.CheckServerName := True;
  // a client holding a TLS 1.2 PSK authenticates the server by it: no certificate trust, TLS 1.2 only
  LOptions.Tls12Psks := ReadTls12Psks;
  if System.Length(LOptions.Tls12Psks) > 0 then
  begin
    LOptions.Tls12PskRequired := True;
    LOptions.SupportedVersions := TArray<UInt16>.Create(TlsWireVersionTls12);
  end
  else
    LOptions.Trust := TInteropCredentials.TrustFromPem(LPkix, ACaPemFile);
  LOptions.SessionCache := LCache;
  // a shared scope so the per-connection rebuilt client configs resume each other's sessions
  if LCache <> nil then
    LOptions.SessionScope := LCrypto.Primitives.GetRandom.GenerateBytes(16);
  LOptions.OfferedGroups := AOfferedGroups;
  // a TLS 1.2-only client builds its own ClientHello, which the dual-version one does not
  if HasArg('--tls12-only') then
    LOptions.SupportedVersions := TArray<UInt16>.Create(TlsWireVersionTls12);
  LOptions.EchConfigList := AEchConfigList;
  // offer status_request and pin a revocation posture so a stapled-revoked peer is evaluated
  LOptions.RequestOcsp := ARequestOcsp;
  LOptions.ApplyRevocation := AApplyRevocation;
  LOptions.RevocationPosture := APosture;
  // mutual TLS: present a client credential when the server requests one
  if AClientCredFile <> '' then
  begin
    LOptions.HasCredential := True;
    LOptions.Credential :=
      TInteropCredentials.ServerCredentialFromFieldFile(LCrypto, LPkix, AClientCredFile);
  end;

  for LConn := 1 to AConnectionCount do
  begin
    LSocket := TInteropSocket.Connect(AHost, APort);
    try
      Result := RunOneClient(LSocket, LCrypto, LOptions, AExchange);
    finally
      LSocket.Free;
    end;
    if Result <> 0 then
      Exit;
  end;
end;

class function TOpenSslInteropRunner.RunOneClient(const ASocket: TInteropSocket;
  const ACryptoProvider: ICryptoProvider; const AOptions: TInteropEngineOptions;
  const AExchange: TClientExchange): Int32;
var
  LEngine: ITlsEngine;
  LResult: TInteropResult;
  LGot: TBytes;
  LI, LCycles: Int32;
  LFound: Boolean;
begin
  Result := 1;
  LEngine := TInteropEngine.Build(ACryptoProvider, AOptions);

  LEngine.StartHandshake;
  LResult := TInteropPump.DriveHandshake(LEngine, ASocket);

  // expect-reject: the handshake must abort with exactly the named alert (e.g. a peer that
  // staples a revoked OCSP response - proving we parse and reject a foreign encoder's staple)
  if AExchange.ExpectReject then
  begin
    if (LResult.Status = TInteropStatus.LocalAlert) and LResult.HasAlert and
      (Ord(LResult.Alert) = AExchange.ExpectRejectAlert) then
    begin
      Writeln('client rejected as expected with alert ', AExchange.ExpectRejectAlert);
      Exit(0);
    end;
    Writeln(ErrOutput, 'expected client reject with alert ', AExchange.ExpectRejectAlert,
      ', got status ', Ord(LResult.Status), ' alert ', Ord(LResult.Alert),
      ' (', LResult.Detail, ')');
    Exit(1);
  end;

  if LResult.Status <> TInteropStatus.Ok then
  begin
    Writeln(ErrOutput, 'client handshake failed: ', LResult.Detail);
    Exit(1);
  end;
  Writeln('ech-status: ', EchStatusName(LEngine.ConnectionInfo.EchStatus));
  if (AExchange.ExpectGroup <> 0) and
    (LEngine.ConnectionInfo.NamedGroup <> AExchange.ExpectGroup) then
  begin
    Writeln(ErrOutput, 'expected named group ', AExchange.ExpectGroup, ', negotiated ',
      LEngine.ConnectionInfo.NamedGroup);
    Exit(1);
  end;
  if (AExchange.ExpectHrr and not LEngine.ConnectionInfo.HelloRetryRequest) or
    (AExchange.ExpectNoHrr and LEngine.ConnectionInfo.HelloRetryRequest) then
  begin
    Writeln(ErrOutput, 'unexpected HelloRetryRequest outcome: ',
      BoolToStr(LEngine.ConnectionInfo.HelloRetryRequest, True));
    Exit(1);
  end;
  Writeln('handshake complete; sending');

  // a trailing newline lets a line-oriented openssl peer (s_server -rev) flush
  TInteropPump.WriteAppData(LEngine, ASocket, TInteropUtils.OctetsOf(AExchange.Message + #10));

  // read past post-handshake records until the echo arrives, longer for an awaited line or an alert
  LCycles := 8;
  if (AExchange.AwaitLine <> '') or AExchange.ExpectRead then
    LCycles := 256;
  LGot := nil;
  for LI := 1 to LCycles do
  begin
    LResult := TInteropPump.PumpAppData(LEngine, ASocket);
    LGot := TInteropUtils.Concat(LGot, LResult.Data);
    if AExchange.AwaitLine <> '' then
    begin
      if Pos(AExchange.AwaitLine, StringOf(LGot)) > 0 then
        Break;
    end
    else if (not AExchange.ExpectRead) and (System.Length(LGot) > 0) then
      Break;
    if LResult.Status <> TInteropStatus.Ok then
      Break;
  end;

  if AExchange.ExpectRead then
  begin
    if (LResult.Status = TInteropStatus.LocalAlert) and LResult.HasAlert and
      (Ord(LResult.Alert) = AExchange.ExpectReadAlert) then
    begin
      Writeln('client read ended as expected with alert ', AExchange.ExpectReadAlert);
      Exit(0);
    end;
    Writeln(ErrOutput, 'expected client read to end with alert ', AExchange.ExpectReadAlert,
      ', got status ', Ord(LResult.Status), ' alert ', Ord(LResult.Alert),
      ' (', LResult.Detail, ')');
    Exit(1);
  end;

  if AExchange.AwaitLine <> '' then
    LFound := Pos(AExchange.AwaitLine, StringOf(LGot)) > 0
  else
    LFound := System.Length(LGot) > 0;
  if LFound then
  begin
    Writeln('received ', System.Length(LGot), ' bytes back');
    if AExchange.Reply <> '' then
      TInteropPump.WriteAppData(LEngine, ASocket, TInteropUtils.OctetsOf(AExchange.Reply + #10));
    Result := 0;
  end
  else
  begin
    if AExchange.AwaitLine <> '' then
      Writeln(ErrOutput, 'client received ', System.Length(LGot), ' bytes, never the awaited line')
    else
      Writeln(ErrOutput, 'client received no application data back');
    Result := 1;
  end;
  TInteropPump.Close(LEngine, ASocket);
end;

class function TOpenSslInteropRunner.Run: Int32;
var
  LRole, LStapleField: string;
  LPort: Word;
  LDataDir, LCredentialFile: string;
  LResumeCount: Int32;
  LStek: ISessionTicketKeyManager;
  LCrypto: ICryptoProvider;
  LPkix: IPkixProvider;
  LCredential: TTlsCredential;
  LStaple: TBytes;
  LFields: TStringList;
  LOfferedGroups: TArray<UInt16>;
  LEchConfigFile, LEchKeyFile, LEchB64: string;
  LEchConfigList: TBytes;
  LEchKeyStore: IEchServerKeyStore;
  LRequestOcsp, LApplyRev: Boolean;
  LPostureStr: string;
  LPosture: TRevocationPosture;
  LExchange: TClientExchange;
  LClientAuth: TClientAuthMode;
  LClientTrust: ITrustAnchorStore;
begin
  LRole := ArgValue('--role', 'server');
  LPort := Word(StrToIntDef(ArgValue('--port', '0'), 0));
  LDataDir := ArgValue('--data-dir', '');
  if LDataDir = '' then
    LDataDir := TInteropUtils.LocateDataDir;
  LCredentialFile := LDataDir + PathDelim + 'Certs' + PathDelim + 'EcP256Chain.txt';
  // a resumption run serves ResumeCount+1 connections over one STEK (the peer's s_client
  // saves the session on the first and resumes it on the next)
  LResumeCount := StrToIntDef(ArgValue('--resume-count', '0'), 0);
  // --ocsp-staple names a field in Certs/OcspStapling.txt; when set the server serves the
  // leaf+issuer chain and staples that OCSP response
  LStapleField := ArgValue('--ocsp-staple', '');
  // Encrypted Client Hello (RFC 9849): --ech-config gives a client the base64 ECHConfigList
  // to offer; --ech-key gives a server the ECH PEM (private key + config) to accept with
  LEchConfigFile := ArgValue('--ech-config', '');
  LEchKeyFile := ArgValue('--ech-key', '');

  try
    LEchConfigList := nil;
    if LEchConfigFile <> '' then
    begin
      LEchB64 := TInteropUtils.ReadAllText(LEchConfigFile);
      LEchB64 := StringReplace(LEchB64, #13, '', [rfReplaceAll]);
      LEchB64 := Trim(StringReplace(LEchB64, #10, '', [rfReplaceAll]));
      LEchConfigList := TInteropUtils.DecodeBase64(LEchB64);
    end;
    // --groups names the offered named groups (comma-separated, most-preferred first); the first
    // leads the key_share (a post-quantum first group also key-shares the first classical one), so
    // "X25519,X25519MLKEM768" forces an HRR onto the hybrid
    LOfferedGroups := ParseGroups(ArgValue('--groups', ''));
    // client revocation flags: offer status_request, pin a posture, and (--expect-reject N)
    // assert the handshake aborts with alert N instead of completing
    LRequestOcsp := HasArg('--request-ocsp');
    LPostureStr := ArgValue('--revocation-posture', '');
    LApplyRev := LPostureStr <> '';
    LPosture := ParsePosture(LPostureStr);
    LExchange := Default(TClientExchange);
    LExchange.Message := ArgValue('--message', 'openssl interop hello');
    // --await-line, --reply and --expect-read-alert N shape the read after the handshake
    LExchange.AwaitLine := ArgValue('--await-line', '');
    LExchange.Reply := ArgValue('--reply', '');
    LExchange.ExpectReject := HasArg('--expect-reject');
    LExchange.ExpectRejectAlert := StrToIntDef(ArgValue('--expect-reject', '0'), 0);
    LExchange.ExpectRead := HasArg('--expect-read-alert');
    LExchange.ExpectReadAlert := StrToIntDef(ArgValue('--expect-read-alert', '0'), 0);
    // --expect-group <name>, --expect-hrr and --expect-no-hrr pin how the key exchange went
    if HasArg('--expect-group') and not TNamedGroupCatalog.TryCode(
      ArgValue('--expect-group', ''), LExchange.ExpectGroup) then
      raise Exception.Create('unknown --expect-group name');
    LExchange.ExpectHrr := HasArg('--expect-hrr');
    LExchange.ExpectNoHrr := HasArg('--expect-no-hrr');
    // refused where they would go unchecked or contradict, so a cell cannot pass vacuously
    if (HasArg('--expect-group') or LExchange.ExpectHrr or LExchange.ExpectNoHrr) and
      ((LRole <> 'client') or LExchange.ExpectReject) then
      raise Exception.Create('the --expect-group and --expect-hrr flags need a completing client');
    if LExchange.ExpectHrr and LExchange.ExpectNoHrr then
      raise Exception.Create('--expect-hrr and --expect-no-hrr exclude each other');
    if LRole = 'client' then
      // --resume-count on a client means it makes ResumeCount+1 connections over one
      // shared cache, resuming a prior session on the later ones
      Result := RunClient(LPort, ArgValue('--host', 'localhost'),
        ArgValue('--ca', ''), ArgValue('--client-cred', ''), LResumeCount + 1,
        LOfferedGroups, LEchConfigList, LRequestOcsp, LApplyRev, LPosture, LExchange)
    else
    begin
      LStek := nil;
      if LResumeCount > 0 then
        LStek := TStekTicketKeyManager.Create(TSupportProviders.Crypto.Primitives.GetRandom)
          as ISessionTicketKeyManager;
      LCrypto := TSupportProviders.Crypto;
      LPkix := TSupportProviders.Pkix;
      LStaple := nil;
      if LStapleField <> '' then
      begin
        LCredentialFile := LDataDir + PathDelim + 'Certs' + PathDelim +
          'OcspStapling.txt';
        LCredential := TInteropCredentials.ServerStaplingCredentialFromFieldFile(
          LCrypto, LCredentialFile);
        LFields := TStringList.Create;
        try
          TInteropUtils.LoadFieldFile(LCredentialFile, LFields);
          LStaple := TInteropUtils.DecodeHex(LFields.Values[LStapleField]);
        finally
          LFields.Free;
        end;
      end
      else
        LCredential := TInteropCredentials.ServerCredentialFromFieldFile(
          LCrypto, LPkix, LCredentialFile);
      LEchKeyStore := nil;
      if LEchKeyFile <> '' then
        LEchKeyStore := TInMemoryEchKeyStore.FromPem(
          BytesOf(TInteropUtils.ReadAllText(LEchKeyFile)), LCrypto);
      // --client-auth requested|required asks the peer for a certificate, verified against the
      // --client-ca PEM
      LClientAuth := TClientAuthMode.None;
      LClientTrust := nil;
      if SameText(ArgValue('--client-auth', ''), 'required') then
        LClientAuth := TClientAuthMode.Required
      else if SameText(ArgValue('--client-auth', ''), 'requested') then
        LClientAuth := TClientAuthMode.Requested;
      if ArgValue('--client-ca', '') <> '' then
        LClientTrust := TInteropCredentials.TrustFromPem(LPkix, ArgValue('--client-ca', ''));
      Result := RunServer(LPort, LCredential, LStaple, LResumeCount + 1, LStek,
        LOfferedGroups, LEchKeyStore, LClientAuth, LClientTrust);
    end;
  except
    on E: Exception do
    begin
      Writeln(ErrOutput, E.ClassName, ': ', E.Message);
      Result := 1;
    end;
  end;
end;

end.
