(* An SMTP server for the tests: a thread of this program that accepts one connection at a time,
   answers the way it was told to and keeps what it received. Its TLS is the one of Blaise
   (TLS 1.3), with the certificate of src/test/tls. *)
unit mailkit.fakeserver;

interface

uses
  SysUtils, StrUtils, Classes, Net.Sockets, Net.Tls.Provider, Net.Tls.Blaise, Encoding.Base64;

const
  FakeTlsFolder = '../src/test/tls/';

type
  TFakeSmtp = class(TThread)
  private
    FProvider: TBlaiseTlsProvider;
    FHandle: Int;
    FSecure: TTlsConn;
    FContext: TTlsContext;
    FPending: string;
    function Receive: string;
    function ReadLine(out Line: string): Boolean;
    procedure Say(const Text: string);
    function Secure: Boolean;
    procedure Serve;
    procedure SayExtensions;
  protected
    procedure Execute; override;
  public
    Listener: Int;
    Port: UInt16;
    { How it behaves: set before the client connects. }
    Implicit, OfferStartTls, OldServer, Silent, TalksAfterStartTls, RefuseData: Boolean;
    AuthWays, WantedUser, WantedPassword, RefusedRecipient: string;
    SizeLimit: Int;
    { What it saw. }
    Connections, Messages: Int;
    Sender, Recipients, Data, SignedIn, Commands: string;
    OverTls: Boolean;
    constructor Create;
    procedure Finish;
  end;

implementation

function WouldBlock(Count: Int64): Boolean; external name '_WouldBlock';
function Interrupted(Count: Int64): Boolean; external name '_Interrupted';

constructor TFakeSmtp.Create;
begin
  inherited Create(True);
  FProvider := TBlaiseTlsProvider.Create();
  FHandle := -1;
  FSecure := nil;
  FContext := nil;
  FPending := '';
  Implicit := False;
  OfferStartTls := False;
  OldServer := False;
  Silent := False;
  TalksAfterStartTls := False;
  RefuseData := False;
  AuthWays := '';
  WantedUser := '';
  WantedPassword := '';
  RefusedRecipient := '';
  SizeLimit := 0;
  Connections := 0;
  Messages := 0;
  Sender := '';
  Recipients := '';
  Data := '';
  SignedIn := '';
  Commands := '';
  OverTls := False;
  Listener := TcpListenEphemeral(INADDR_LOOPBACK, 8, Port);
end;

procedure TFakeSmtp.Finish;
begin
  { wakes the accept }
  Shutdown(Listener, SHUT_RDWR);
  inherited WaitFor();
  CloseSocket(Listener);
end;

function TFakeSmtp.Secure: Boolean;
begin
  Result := FSecure <> nil;
end;

function TFakeSmtp.Receive: string;
var
  Buffer: Pointer;
  Count: Int64;
begin
  Result := '';
  if FSecure <> nil then
  begin
    FSecure.IoTimeoutMs := 3000;
    Exit(FSecure.Read(4096));
  end;
  Buffer := GetMem(4096);
  try
    while True do
    begin
      Count := Recv(FHandle, Buffer, 4096, 0);
      if Count > 0 then
        Exit(BytesToString(Buffer, Int32(Count)));
      if Count = 0 then
        Exit;
      if Interrupted(Count) then
        Continue;
      if not WouldBlock(Count) or (WaitFd(FHandle, False, 3000) <> 1) then
        Exit;
    end;
  finally
    FreeMem(Buffer);
  end;
end;

function TFakeSmtp.ReadLine(out Line: string): Boolean;
var
  Position: Int;
  Piece: string;
begin
  Line := '';
  Position := Pos(#10, FPending);
  while Position < 0 do
  begin
    Piece := Receive();
    if Piece = '' then
      Exit(False);
    FPending := FPending + Piece;
    Position := Pos(#10, FPending);
  end;
  Line := Copy(FPending, 0, Position);
  FPending := Copy(FPending, Position + 1, Length(FPending) - Position - 1);
  if (Line <> '') and (Line[Length(Line) - 1] = 13) then
    Line := Copy(Line, 0, Length(Line) - 1);
  Result := True;
end;

procedure TFakeSmtp.Say(const Text: string);
var
  Wire: string;
begin
  Wire := Text + #13#10;
  if FSecure <> nil then
  begin
    FSecure.IoTimeoutMs := 3000;
    FSecure.Write(Wire);
  end
  else
    Net.Sockets.Send(FHandle, PChar(Wire), Length(Wire), MSG_NOSIGNAL());
end;

procedure TFakeSmtp.SayExtensions;
var
  Lines: string;
begin
  Lines := '250-fake.example.com';
  if OfferStartTls and not Secure() then
    Lines := Lines + #13#10 + '250-STARTTLS';
  if AuthWays <> '' then
    Lines := Lines + #13#10 + '250-AUTH ' + AuthWays;
  if SizeLimit > 0 then
    Lines := Lines + #13#10 + '250-SIZE ' + IntToStr(SizeLimit);
  Say(Lines + #13#10 + '250 8BITMIME');
end;

procedure TFakeSmtp.Serve;
var
  Line, Verb, Rest, Decoded, Name, Secret, Body: string;
  Space, Zero: Int;
begin
  if Implicit then
  begin
    FContext := FProvider.CreateServerContext(FakeTlsFolder + 'server.pem', FakeTlsFolder + 'server.key');
    FSecure := FContext.NewConn(FHandle, '');
    FSecure.IoTimeoutMs := 3000;
    if not FSecure.Handshake() then
      Exit;
  end;
  if Silent then
  begin
    { says nothing until the client goes away }
    while ReadLine(Line) do
      Line := '';
    Exit;
  end;
  Say('220 fake.example.com ESMTP');
  while ReadLine(Line) do
  begin
    Space := Pos(' ', Line);
    Verb := UpperCase(Line);
    Rest := '';
    if Space >= 0 then
    begin
      Verb := UpperCase(Copy(Line, 0, Space));
      Rest := Copy(Line, Space + 1, Length(Line) - Space - 1);
    end;
    Commands := Commands + Verb + ' ';
    if Verb = 'EHLO' then
    begin
      if OldServer then
        Say('502 what?')
      else
        SayExtensions();
    end
    else if Verb = 'HELO' then
      Say('250 fake.example.com')
    else if Verb = 'STARTTLS' then
    begin
      if TalksAfterStartTls then
        { a line in clear right behind the reply: someone in the middle wrote it }
        Say('220 go ahead' + #13#10 + '250 injected')
      else
        Say('220 go ahead');
      FContext := FProvider.CreateServerContext(FakeTlsFolder + 'server.pem', FakeTlsFolder + 'server.key');
      FSecure := FContext.NewConn(FHandle, '');
      FSecure.IoTimeoutMs := 3000;
      if not FSecure.Handshake() then
        Exit;
    end
    else if Verb = 'AUTH' then
    begin
      Name := '';
      Secret := '';
      if UpperCase(Copy(Rest, 0, 5)) = 'PLAIN' then
      begin
        Decoded := Base64Decode(Copy(Rest, 6, Length(Rest) - 6));
        { nothing, a zero, the user, a zero, the password }
        Decoded := Copy(Decoded, 1, Length(Decoded) - 1);
        Zero := Pos(#0, Decoded);
        if Zero >= 0 then
        begin
          Name := Copy(Decoded, 0, Zero);
          Secret := Copy(Decoded, Zero + 1, Length(Decoded) - Zero - 1);
        end;
      end
      else
      begin
        Say('334 VXNlcm5hbWU6');
        if not ReadLine(Line) then
          Exit;
        Name := Base64Decode(Line);
        Say('334 UGFzc3dvcmQ6');
        if not ReadLine(Line) then
          Exit;
        Secret := Base64Decode(Line);
      end;
      if (Name = WantedUser) and (Secret = WantedPassword) then
      begin
        SignedIn := Name;
        Say('235 welcome');
      end
      else
        Say('535 5.7.8 no');
    end
    else if Verb = 'MAIL' then
    begin
      Sender := Rest;
      Say('250 ok');
    end
    else if Verb = 'RCPT' then
    begin
      if (RefusedRecipient <> '') and (Pos(RefusedRecipient, Rest) >= 0) then
        Say('550 5.1.1 nobody of that name')
      else
      begin
        Recipients := Recipients + Rest + ' ';
        Say('250 ok');
      end;
    end
    else if Verb = 'DATA' then
    begin
      Say('354 go on');
      Body := '';
      while ReadLine(Line) and (Line <> '.') do
      begin
        if (Line <> '') and (Line[0] = 46) then
          Line := Copy(Line, 1, Length(Line) - 1);
        Body := Body + Line + #10;
      end;
      if RefuseData then
        Say('554 5.7.1 not this one')
      else
      begin
        Data := Body;
        OverTls := Secure();
        Messages := Messages + 1;
        Say('250 queued');
      end;
    end
    else if Verb = 'QUIT' then
    begin
      Say('221 bye');
      Exit;
    end
    else
      Say('500 what?');
  end;
end;

procedure TFakeSmtp.Execute;
begin
  while True do
  begin
    FHandle := AcceptConn(Listener);
    if FHandle < 0 then
      Exit;
    Connections := Connections + 1;
    MakeNonBlocking(FHandle);
    SuppressSigPipe(FHandle);
    FPending := '';
    FSecure := nil;
    FContext := nil;
    try
      Serve();
    except
      on Problem: Exception do
        Commands := Commands + '[' + Problem.Message + '] ';
    end;
    if FSecure <> nil then
    begin
      try
        FSecure.IoTimeoutMs := 200;
        FSecure.Close();
      except
        on Problem: Exception do
          FPending := '';
      end;
    end;
    FSecure := nil;
    CloseSocket(FHandle);
  end;
end;

end.
