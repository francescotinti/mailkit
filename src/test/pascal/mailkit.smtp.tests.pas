(* The client against the server of mailkit.fakeserver: in clear, with STARTTLS, with TLS from
   the first byte, signing in, and every way the server can say no. *)
unit mailkit.smtp.tests;

interface

uses
  blaise.testing, SysUtils, StrUtils, DateUtils, Generics.Collections, Encoding.Base64, Net.Sockets, Net.Tls.Provider, Net.Tls.Blaise,
  mailkit.core, mailkit.message, mailkit.connection, mailkit.smtp, mailkit.fakeserver;

type
  TMailSmtpTests = class(TTestCase)
  private
    FServer: TFakeSmtp;
    function NewClient(Security: TMailSecurity): TSmtpClient;
    function NewMessage: TMailMessage;
    { '' when the message went, else "fault code detail" }
    function Outcome(Client: TSmtpClient; Message: TMailMessage): string;
    function ConfigProblem(const Url: string): string;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestInClear;
    procedure TestStartTls;
    procedure TestTlsFromTheFirstByte;
    procedure TestACertificateThatIsNotTrusted;
    procedure TestStartTlsThatIsNotOffered;
    procedure TestTextBehindTheReplyToStartTls;
    procedure TestSigningIn;
    procedure TestSigningInRefused;
    procedure TestNoPasswordWithoutTls;
    procedure TestARecipientRefused;
    procedure TestAMessageRefused;
    procedure TestTooLarge;
    procedure TestAnOldServer;
    procedure TestAServerThatSaysNothing;
    procedure TestNobodyThere;
    procedure TestLinesThatStartWithADot;
    procedure TestTheAddressOfTheServer;
    procedure TestWithoutOpenSsl;
  end;

implementation

const
  LineEnd = #13#10;

procedure TMailSmtpTests.SetUp;
begin
  FServer := TFakeSmtp.Create();
  FServer.Start();
end;

procedure TMailSmtpTests.TearDown;
begin
  FServer.Finish();
end;

function TMailSmtpTests.NewClient(Security: TMailSecurity): TSmtpClient;
begin
  Result := TSmtpClient.Create();
  Result.Host := 'localhost';
  Result.Port := FServer.Port;
  Result.Security := Security;
  Result.CaFile := FakeTlsFolder + 'ca.pem';
  Result.HeloName := 'client.example.com';
  Result.IoTimeoutMs := 3000;
end;

function TMailSmtpTests.NewMessage: TMailMessage;
begin
  Result := TMailMessage.Create();
  Result.From := 'shop@example.com';
  Result.AddTo('ada@example.com');
  Result.AddBcc('bob@example.com');
  Result.Subject := 'Your order';
  Result.Text := 'Thank you.';
end;

function TMailSmtpTests.Outcome(Client: TSmtpClient; Message: TMailMessage): string;
var
  Fault: TMailFault;
  Code: Int;
  Detail: string;
begin
  if Client.TrySend(Message, Fault, Code, Detail) then
    Exit('');
  Result := MailFaultName(Fault) + ' ' + IntToStr(Code) + ' ' + Detail;
end;

function TMailSmtpTests.ConfigProblem(const Url: string): string;
var
  Client: TSmtpClient;
begin
  Client := TSmtpClient.Create();
  Client.Host := 'before.example.com';
  Result := '';
  try
    Client.Configure(Url);
  except
    on Problem: EMail do
      Result := MailFaultName(Problem.Fault);
  end;
  { a refusal changes nothing }
  if Result <> '' then
    AssertEquals('before.example.com', Client.Host);
end;

procedure TMailSmtpTests.TestInClear;
var
  Client: TSmtpClient;
begin
  Client := NewClient(msNone);
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals(1, FServer.Messages);
  AssertEquals('FROM:<shop@example.com>', FServer.Sender);
  AssertEquals('TO:<ada@example.com> TO:<bob@example.com> ', FServer.Recipients);
  AssertTrue(Pos('Subject: Your order' + #10, FServer.Data) >= 0);
  AssertTrue(Pos(#10 + 'VGhhbmsgeW91Lg==' + #10, FServer.Data) >= 0);
  AssertTrue(Pos('bob', FServer.Data) < 0);
  AssertFalse(FServer.OverTls);
  AssertFalse(Client.Secured);
  AssertEquals('', Client.SignedInWith);
  AssertEquals('EHLO MAIL RCPT RCPT DATA ', Copy(FServer.Commands, 0, 25));
  { a second message, a second connection }
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals(2, FServer.Messages);
  AssertEquals(2, FServer.Connections);
end;

procedure TMailSmtpTests.TestStartTls;
var
  Client: TSmtpClient;
begin
  FServer.OfferStartTls := True;
  Client := NewClient(msStartTls);
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals(1, FServer.Messages);
  AssertTrue(FServer.OverTls);
  AssertTrue(Client.Secured);
  { the greeting again after the handshake }
  AssertEquals('EHLO STARTTLS EHLO MAIL ', Copy(FServer.Commands, 0, 24));
  { the address in numbers, the name the certificate is for said apart }
  Client := NewClient(msStartTls);
  Client.Host := '127.0.0.1';
  Client.TlsName := 'localhost';
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals(2, FServer.Messages);
end;

procedure TMailSmtpTests.TestTlsFromTheFirstByte;
var
  Client: TSmtpClient;
begin
  FServer.Implicit := True;
  Client := NewClient(msTls);
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals(1, FServer.Messages);
  AssertTrue(FServer.OverTls);
  AssertTrue(Client.Secured);
  AssertEquals('EHLO MAIL ', Copy(FServer.Commands, 0, 10));
  AssertTrue(MailTlsInUse() <> '');
end;

procedure TMailSmtpTests.TestACertificateThatIsNotTrusted;
var
  Client: TSmtpClient;
begin
  FServer.Implicit := True;
  { only the certificates of the system: none of them signed this one }
  Client := NewClient(msTls);
  Client.CaFile := '';
  AssertEquals('tls 0', Copy(Outcome(Client, NewMessage()), 0, 5));
  { someone else's }
  Client := NewClient(msTls);
  Client.CaFile := FakeTlsFolder + 'other-ca.pem';
  AssertEquals('tls 0', Copy(Outcome(Client, NewMessage()), 0, 5));
  { a file that holds no certificate }
  Client := NewClient(msTls);
  Client.CaFile := FakeTlsFolder + 'server.key';
  AssertEquals('tls 0 no certificate could be read from ' + FakeTlsFolder + 'server.key', Outcome(Client, NewMessage()));
  { a certificate of another name }
  Client := NewClient(msTls);
  Client.TlsName := 'mail.example.com';
  AssertEquals('tls 0', Copy(Outcome(Client, NewMessage()), 0, 5));
  AssertEquals(0, FServer.Messages);
  AssertEquals('', FServer.Commands);
  AssertFalse(Client.Secured);
end;

procedure TMailSmtpTests.TestStartTlsThatIsNotOffered;
var
  Client: TSmtpClient;
begin
  Client := NewClient(msStartTls);
  Client.User := 'ada';
  Client.Password := 'secret';
  AssertEquals('starttls 0 ', Outcome(Client, NewMessage()));
  { nothing went in clear: not the message, not the password }
  AssertEquals(0, FServer.Messages);
  AssertEquals('EHLO ', FServer.Commands);
end;

procedure TMailSmtpTests.TestTextBehindTheReplyToStartTls;
var
  Client: TSmtpClient;
begin
  FServer.OfferStartTls := True;
  FServer.TalksAfterStartTls := True;
  Client := NewClient(msStartTls);
  AssertEquals('protocol 0 text after the reply to STARTTLS', Outcome(Client, NewMessage()));
  AssertEquals(0, FServer.Messages);
end;

procedure TMailSmtpTests.TestSigningIn;
var
  Client: TSmtpClient;
begin
  FServer.Implicit := True;
  FServer.AuthWays := 'LOGIN PLAIN';
  FServer.WantedUser := 'shop@example.com';
  FServer.WantedPassword := 'pass word:with/signs';
  Client := NewClient(msTls);
  Client.User := 'shop@example.com';
  Client.Password := 'pass word:with/signs';
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals('PLAIN', Client.SignedInWith);
  AssertEquals('shop@example.com', FServer.SignedIn);
  AssertEquals('EHLO AUTH MAIL ', Copy(FServer.Commands, 0, 15));
  { a server that knows LOGIN only }
  FServer.SignedIn := '';
  FServer.AuthWays := 'LOGIN';
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals('LOGIN', Client.SignedInWith);
  AssertEquals('shop@example.com', FServer.SignedIn);
  { over STARTTLS }
  FServer.Implicit := False;
  FServer.OfferStartTls := True;
  FServer.SignedIn := '';
  Client.Security := msStartTls;
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals('shop@example.com', FServer.SignedIn);
  AssertEquals(3, FServer.Messages);
end;

procedure TMailSmtpTests.TestSigningInRefused;
var
  Client: TSmtpClient;
begin
  FServer.Implicit := True;
  FServer.AuthWays := 'PLAIN';
  FServer.WantedUser := 'ada';
  FServer.WantedPassword := 'right';
  Client := NewClient(msTls);
  Client.User := 'ada';
  Client.Password := 'wrong';
  AssertEquals('auth.refused 535 5.7.8 no', Outcome(Client, NewMessage()));
  FServer.AuthWays := 'LOGIN';
  AssertEquals('auth.refused 535 5.7.8 no', Outcome(Client, NewMessage()));
  { ways this client does not know }
  FServer.AuthWays := 'CRAM-MD5 XOAUTH2';
  AssertEquals('auth.unsupported 0 CRAM-MD5 XOAUTH2', Outcome(Client, NewMessage()));
  { a server that does not let anybody sign in }
  FServer.AuthWays := '';
  AssertEquals('auth.unsupported 0 ', Outcome(Client, NewMessage()));
  AssertEquals(0, FServer.Messages);
  AssertTrue(Pos('MAIL', FServer.Commands) < 0);
end;

procedure TMailSmtpTests.TestNoPasswordWithoutTls;
var
  Client: TSmtpClient;
begin
  FServer.AuthWays := 'PLAIN';
  Client := NewClient(msNone);
  Client.User := 'ada';
  Client.Password := 'secret';
  AssertEquals('insecure 0 ', Outcome(Client, NewMessage()));
  Sleep(100);
  { not even a connection }
  AssertEquals(0, FServer.Connections);
end;

procedure TMailSmtpTests.TestARecipientRefused;
var
  Client: TSmtpClient;
begin
  FServer.RefusedRecipient := 'bob@';
  Client := NewClient(msNone);
  AssertEquals('recipient 550 bob@example.com 5.1.1 nobody of that name', Outcome(Client, NewMessage()));
  { all or none }
  AssertEquals(0, FServer.Messages);
  AssertTrue(Pos('DATA', FServer.Commands) < 0);
end;

procedure TMailSmtpTests.TestAMessageRefused;
var
  Client: TSmtpClient;
begin
  FServer.RefuseData := True;
  Client := NewClient(msNone);
  AssertEquals('data 554 5.7.1 not this one', Outcome(Client, NewMessage()));
  AssertEquals(0, FServer.Messages);
end;

procedure TMailSmtpTests.TestTooLarge;
var
  Client: TSmtpClient;
  Message: TMailMessage;
begin
  FServer.SizeLimit := 1000;
  Client := NewClient(msNone);
  AssertEquals('', Outcome(Client, NewMessage()));
  Message := NewMessage();
  Message.Attach('big.bin', 'application/octet-stream', DupeString('x', 2000));
  AssertEquals('size 0', Copy(Outcome(Client, Message), 0, 6));
  AssertEquals(1, FServer.Messages);
end;

procedure TMailSmtpTests.TestAnOldServer;
var
  Client: TSmtpClient;
begin
  FServer.OldServer := True;
  Client := NewClient(msNone);
  AssertEquals('', Outcome(Client, NewMessage()));
  AssertEquals('EHLO HELO MAIL ', Copy(FServer.Commands, 0, 15));
  { it cannot do what was asked }
  Client := NewClient(msStartTls);
  AssertEquals('greeting 502 what?', Outcome(Client, NewMessage()));
  AssertEquals(1, FServer.Messages);
end;

procedure TMailSmtpTests.TestAServerThatSaysNothing;
var
  Client: TSmtpClient;
  Started: Int64;
begin
  FServer.Silent := True;
  Client := NewClient(msNone);
  Client.IoTimeoutMs := 300;
  Started := InstantNow().ToUnixMillis();
  AssertEquals('timeout 0 ', Outcome(Client, NewMessage()));
  AssertTrue(InstantNow().ToUnixMillis() - Started < 2000);
end;

procedure TMailSmtpTests.TestNobodyThere;
var
  Client: TSmtpClient;
  Free: UInt16;
  Listener: Int;
begin
  { a port where nobody listens any more }
  Listener := TcpListenEphemeral(INADDR_LOOPBACK, 1, Free);
  CloseSocket(Listener);
  Client := NewClient(msNone);
  Client.Port := Free;
  Client.ConnectTimeoutMs := 500;
  AssertEquals('connect 0 localhost:' + IntToStr(Free), Outcome(Client, NewMessage()));
  Client.Host := 'no-such-host.invalid';
  AssertEquals('resolve 0 no-such-host.invalid', Outcome(Client, NewMessage()));
  Client.Host := '';
  AssertEquals('config 0 no host', Outcome(Client, NewMessage()));
end;

procedure TMailSmtpTests.TestLinesThatStartWithADot;
var
  Client: TSmtpClient;
  Everyone: TList<string>;
begin
  Client := NewClient(msNone);
  Everyone := TList<string>.Create();
  Everyone.Add('ada@example.com');
  Client.SendData('shop@example.com', Everyone, '.first' + LineEnd + 'second' + LineEnd + '.' + LineEnd + '..third' + LineEnd + 'last');
  AssertEquals('.first' + #10 + 'second' + #10 + '.' + #10 + '..third' + #10 + 'last' + #10, FServer.Data);
  AssertEquals(1, FServer.Messages);
end;

procedure TMailSmtpTests.TestTheAddressOfTheServer;
var
  Client: TSmtpClient;
begin
  Client := TSmtpClient.Create();
  Client.Configure('smtp://localhost');
  AssertEquals('localhost', Client.Host);
  AssertEquals(25, Client.Port);
  AssertTrue(Client.Security = msNone);
  AssertEquals('', Client.User);
  Client.Configure('smtps://mail.example.com');
  AssertEquals(465, Client.Port);
  AssertTrue(Client.Security = msTls);
  Client.Configure('smtp+starttls://mail.example.com');
  AssertEquals(587, Client.Port);
  AssertTrue(Client.Security = msStartTls);
  Client.Configure('smtps://shop%40example.com:p%3Ass%2Fw%40rd%25@mail.example.com:2465');
  AssertEquals('mail.example.com', Client.Host);
  AssertEquals(2465, Client.Port);
  AssertEquals('shop@example.com', Client.User);
  AssertEquals('p:ss/w@rd%', Client.Password);
  { a user alone: the password comes from elsewhere, and a new address forgets the old user }
  Client.Configure('smtp+starttls://ada@mail.example.com');
  AssertEquals('ada', Client.User);
  AssertEquals('', Client.Password);
  Client.Configure('smtp://[::1]:2525');
  AssertEquals('::1', Client.Host);
  AssertEquals(2525, Client.Port);
  AssertEquals('', Client.User);
  Client.Configure('smtp://[::1]');
  AssertEquals(25, Client.Port);
  AssertEquals('config', ConfigProblem(''));
  AssertEquals('config', ConfigProblem('localhost'));
  AssertEquals('config', ConfigProblem('http://localhost'));
  AssertEquals('config', ConfigProblem('smtp://'));
  AssertEquals('config', ConfigProblem('smtp://host/path'));
  AssertEquals('config', ConfigProblem('smtp://host:0'));
  AssertEquals('config', ConfigProblem('smtp://host:99999'));
  AssertEquals('config', ConfigProblem('smtp://host:25x'));
  AssertEquals('config', ConfigProblem('smtp://host:'));
  AssertEquals('config', ConfigProblem('smtp://ho st'));
  AssertEquals('config', ConfigProblem('smtp://ho_st'));
  AssertEquals('config', ConfigProblem('smtp://@host'));
  AssertEquals('config', ConfigProblem('smtp://user%4@host'));
  AssertEquals('config', ConfigProblem('smtp://user:pa%zz@host'));
  AssertEquals('config', ConfigProblem('smtp://user%0Ax@host'));
  AssertEquals('config', ConfigProblem('smtp://[::1'));
  AssertEquals('config', ConfigProblem('smtp://[::1]x'));
  AssertEquals('config', ConfigProblem('smtp://a:b:c'));
  AssertEquals('', ConfigProblem('smtp://relay.example.com:2525'));
end;

procedure TMailSmtpTests.TestWithoutOpenSsl;
var
  Client: TSmtpClient;
begin
  { the TLS of Blaise on both sides }
  MailTlsUse(TBlaiseTlsProvider.Create());
  try
    FServer.OfferStartTls := True;
    Client := NewClient(msStartTls);
    AssertEquals('', Outcome(Client, NewMessage()));
    AssertTrue(FServer.OverTls);
    AssertEquals('the program''s', MailTlsInUse());
    Client := NewClient(msStartTls);
    Client.CaFile := '';
    AssertEquals('tls 0', Copy(Outcome(Client, NewMessage()), 0, 5));
  finally
    MailTlsUse(nil);
  end;
  AssertEquals(1, FServer.Messages);
end;

initialization
  RegisterTest(TMailSmtpTests);
end.
