(* A TCP connection to a server of mail, in clear or over TLS, where every wait has a limit.

   TLS can start with the connection (StartTls right after Open) or later, over a connection
   already in use (STARTTLS). The certificate of the server is always verified: against the
   certificates of the system and those of the file given to StartTls, for the name given (the
   host, if none is). There is no way of turning that off.

   Which TLS: if the program has installed a provider (GTlsProvider of Net.Tls.Provider), that
   one. Otherwise OpenSSL 3 when the machine has it (libssl.so.3, loaded at the first
   connection: TLS 1.2 and 1.3), and when it has not, the TLS of Blaise, which needs no library
   and speaks TLS 1.3 only: a server that stops at TLS 1.2 refuses it. MailTlsUse says which
   one instead.

   Waiting: in clear, the thread waits (poll). Over TLS the waits are those of the TLS of
   Blaise: inside a fiber they park the fiber, outside they wait in the thread. Looking up the
   name of the host is the system's, and has no limit of ours.

   Not safe for several threads at once: one connection, one dialogue. *)
unit mailkit.connection;

interface

uses
  SysUtils, StrUtils, DateUtils, Net.Sockets, Net.Tls.Provider, Net.Tls.Blaise, mailkit.core;

const
  { a line of a reply longer than this is not SMTP }
  MailLongestLine = 4096;

type
  TMailConnection = class
  private
    FHandle: Int;
    FTlsContext: TTlsContext;
    FTlsConn: TTlsConn;
    FPending: string;
    FHost: string;
    function Receive: string;
  public
    ConnectTimeoutMs, IoTimeoutMs: Int;
    constructor Create;
    { Raises EMail: mfResolve, mfConnect. }
    procedure Open(const Host: string; Port: Int);
    { The handshake, now. Raises EMail (mfTls) with what the TLS said. }
    procedure StartTls(const CaFile, Name: string);
    { Raises EMail: mfTimeout when the server does not read, mfConnect when it is gone. }
    procedure Put(const Text: string);
    { The next line, without its end. Raises EMail: mfTimeout, mfConnect, mfProtocol. }
    function ReadLine: string;
    { Something has arrived that nobody has read yet. }
    function Pending: Boolean;
    function Secure: Boolean;
    function Connected: Boolean;
    procedure Shut;
  end;

procedure MailTlsUse(Provider: TTlsProvider);
{ 'OpenSSL', 'Blaise (TLS 1.3 only)', 'the program''s'; '' before the first handshake. }
function MailTlsInUse: string;

implementation

function WouldBlock(Count: Int64): Boolean; external name '_WouldBlock';
function Interrupted(Count: Int64): Boolean; external name '_Interrupted';
function c_getpeername(Handle: Int32; Address, AddressLength: Pointer): Int32; external name 'getpeername';

var
  ChosenTls: TTlsProvider;
  ChosenName: string;

procedure MailTlsUse(Provider: TTlsProvider);
begin
  ChosenTls := Provider;
  ChosenName := '';
  if Provider <> nil then
    ChosenName := 'the program''s';
end;

function MailTlsInUse: string;
begin
  Result := ChosenName;
end;

{ A context that verifies the certificate of the other side. }
function NewTlsContext: TTlsContext;
var
  Candidate: TTlsProvider;
begin
  if ChosenTls <> nil then
    Exit(ChosenTls.CreateClientContext(True));
  if GTlsProvider <> nil then
  begin
    ChosenName := 'the program''s';
    Exit(GTlsProvider.CreateClientContext(True));
  end;
  Candidate := TOpenSSLProvider.Create();
  try
    Result := Candidate.CreateClientContext(True);
    ChosenTls := Candidate;
    ChosenName := 'OpenSSL';
  except
    on Missing: ETlsUnavailable do
    begin
      { no OpenSSL on this machine }
      ChosenTls := TBlaiseTlsProvider.Create();
      ChosenName := 'Blaise (TLS 1.3 only)';
      Result := ChosenTls.CreateClientContext(True);
    end;
  end;
end;

function NowMillis: Int64;
begin
  Result := InstantNow().ToUnixMillis();
end;

function AtLeastOne(Value: Int): Int;
begin
  Result := Value;
  if Result < 1 then
    Result := 1;
end;

constructor TMailConnection.Create;
begin
  inherited Create();
  FHandle := -1;
  FTlsContext := nil;
  FTlsConn := nil;
  FPending := '';
  FHost := '';
  ConnectTimeoutMs := 5000;
  IoTimeoutMs := 5000;
end;

function TMailConnection.Connected: Boolean;
begin
  Result := FHandle >= 0;
end;

function TMailConnection.Secure: Boolean;
begin
  Result := FTlsConn <> nil;
end;

function TMailConnection.Pending: Boolean;
begin
  Result := FPending <> '';
end;

procedure TMailConnection.Shut;
begin
  if FTlsConn <> nil then
  begin
    { tells the other side that this is the end, if it listens: it does not wait for long }
    try
      FTlsConn.IoTimeoutMs := 200;
      FTlsConn.Close();
    except
      on Problem: Exception do
        FPending := '';
    end;
    FTlsConn := nil;
    FTlsContext := nil;
  end;
  if FHandle >= 0 then
    CloseSocket(FHandle);
  FHandle := -1;
  FPending := '';
end;

procedure TMailConnection.Open(const Host: string; Port: Int);
var
  Addresses: TResolvedAddrs;
  Index, Handle: Int;
  PeerLength: Int32;
  Peer: array[0..127] of Byte;
  Reached: Boolean;
begin
  Shut();
  FHost := Host;
  try
    Addresses := ResolveHost(Host, UInt16(Port));
  except
    on Problem: Exception do
      raise EMail.CreateFault(mfResolve, 0, Host);
  end;
  if Length(Addresses) = 0 then
    raise EMail.CreateFault(mfResolve, 0, Host);
  for Index := 0 to Length(Addresses) - 1 do
  begin
    Handle := Socket(Addresses[Index].Family, Addresses[Index].SockType, Addresses[Index].Protocol);
    if Handle < 0 then
      Continue;
    SuppressSigPipe(Handle);
    { never waits inside the system: the waits are ours, with their limits }
    MakeNonBlocking(Handle);
    Reached := Connect(Handle, PChar(Addresses[Index].Addr), Length(Addresses[Index].Addr)) = 0;
    if not Reached then
    begin
      { on its way: writable when it is decided, and it has a peer only if it went well }
      PeerLength := 128;
      Reached := (WaitFd(Handle, True, AtLeastOne(ConnectTimeoutMs)) = 1) and (c_getpeername(Handle, @Peer, @PeerLength) = 0);
    end;
    if Reached then
    begin
      FHandle := Handle;
      Exit;
    end;
    CloseSocket(Handle);
  end;
  raise EMail.CreateFault(mfConnect, 0, Host + ':' + IntToStr(Port));
end;

procedure TMailConnection.StartTls(const CaFile, Name: string);
var
  Wanted, Why: string;
begin
  if FHandle < 0 then
    raise EMail.CreateFault(mfConnect, 0, 'not connected');
  Why := '';
  try
    FTlsContext := NewTlsContext();
    if FTlsContext = nil then
      Why := 'no context'
    else if (CaFile <> '') and not FTlsContext.TrustCertFile(CaFile) then
      Why := 'no certificate could be read from ' + CaFile
    else
    begin
      Wanted := Name;
      if Wanted = '' then
        Wanted := FHost;
      FTlsConn := FTlsContext.NewConn(FHandle, Wanted);
      if FTlsConn = nil then
        Why := 'no connection'
      else
      begin
        FTlsConn.IoTimeoutMs := AtLeastOne(ConnectTimeoutMs);
        if not FTlsConn.Handshake() then
        begin
          Why := FTlsConn.LastError;
          if Why = '' then
            Why := 'the handshake failed';
        end;
      end;
    end;
  except
    on Problem: Exception do
      Why := Problem.Message;
  end;
  if Why <> '' then
  begin
    FTlsConn := nil;
    FTlsContext := nil;
    Shut();
    raise EMail.CreateFault(mfTls, 0, Why);
  end;
end;

procedure TMailConnection.Put(const Text: string);
var
  Rest: Int;
  Count, Started: Int64;
  Position: PChar;
begin
  if FHandle < 0 then
    raise EMail.CreateFault(mfConnect, 0, 'not connected');
  if FTlsConn <> nil then
  begin
    Started := NowMillis();
    FTlsConn.IoTimeoutMs := AtLeastOne(IoTimeoutMs);
    if not FTlsConn.Write(Text) then
    begin
      if NowMillis() - Started >= AtLeastOne(IoTimeoutMs) then
        raise EMail.CreateFault(mfTimeout, 0, 'sending');
      raise EMail.CreateFault(mfConnect, 0, FTlsConn.LastError);
    end;
    Exit;
  end;
  Rest := Length(Text);
  Position := PChar(Text);
  while Rest > 0 do
  begin
    Count := Net.Sockets.Send(FHandle, Position, Rest, MSG_NOSIGNAL());
    if Count > 0 then
    begin
      Position := Position + Count;
      Rest := Rest - Int32(Count);
    end
    else if Interrupted(Count) then
      Continue
    else if WouldBlock(Count) then
    begin
      { the other side does not read: wait for room, not for ever }
      if WaitFd(FHandle, True, AtLeastOne(IoTimeoutMs)) <> 1 then
        raise EMail.CreateFault(mfTimeout, 0, 'sending');
    end
    else
      raise EMail.CreateFault(mfConnect, 0, 'the connection fell while sending');
  end;
end;

{ What has arrived, waiting up to IoTimeoutMs for the first byte. }
function TMailConnection.Receive: string;
var
  Buffer: Pointer;
  Count, Started: Int64;
begin
  Result := '';
  if FHandle < 0 then
    raise EMail.CreateFault(mfConnect, 0, 'not connected');
  if FTlsConn <> nil then
  begin
    Started := NowMillis();
    FTlsConn.IoTimeoutMs := AtLeastOne(IoTimeoutMs);
    Result := FTlsConn.Read(MailLongestLine);
    if Result = '' then
    begin
      if NowMillis() - Started >= AtLeastOne(IoTimeoutMs) then
        raise EMail.CreateFault(mfTimeout, 0, '');
      raise EMail.CreateFault(mfConnect, 0, 'the server closed the connection');
    end;
    Exit;
  end;
  Buffer := GetMem(MailLongestLine);
  try
    while True do
    begin
      Count := Recv(FHandle, Buffer, MailLongestLine, 0);
      if Count > 0 then
        Exit(BytesToString(Buffer, Int32(Count)));
      if Count = 0 then
        raise EMail.CreateFault(mfConnect, 0, 'the server closed the connection');
      if Interrupted(Count) then
        Continue;
      if not WouldBlock(Count) then
        raise EMail.CreateFault(mfConnect, 0, 'the connection fell');
      if WaitFd(FHandle, False, AtLeastOne(IoTimeoutMs)) <> 1 then
        raise EMail.CreateFault(mfTimeout, 0, '');
    end;
  finally
    FreeMem(Buffer);
  end;
end;

function TMailConnection.ReadLine: string;
var
  Position: Int;
begin
  Position := Pos(#10, FPending);
  while Position < 0 do
  begin
    if Length(FPending) > MailLongestLine then
      raise EMail.CreateFault(mfProtocol, 0, 'a line too long');
    FPending := FPending + Receive();
    Position := Pos(#10, FPending);
  end;
  Result := Copy(FPending, 0, Position);
  FPending := Copy(FPending, Position + 1, Length(FPending) - Position - 1);
  if (Result <> '') and (Result[Length(Result) - 1] = 13) then
    Result := Copy(Result, 0, Length(Result) - 1);
end;

end.
