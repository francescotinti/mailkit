(* An SMTP client: one message, one connection.

     Client := TSmtpClient.Create();
     Client.Configure('smtps://shop%40example.com@mail.example.com');
     Client.Password := Secret;
     Client.Send(Message);

   Three ways of reaching the server, said by the address (Configure) or by Security:

     smtp://host[:25]             in clear, for the relay of the machine or of the inner network
     smtp+starttls://host[:587]   starts in clear, then asks for TLS (STARTTLS)
     smtps://host[:465]           TLS from the first byte

   With smtp+starttls a server that does not offer STARTTLS is an error (mfNoStartTls): TLS is
   never "used if there": whoever sits in the middle could take the offer away. What arrives in
   clear before the handshake and was not read is an error too (it would be read as if it had
   come over TLS).

   Signing in: User and Password, with AUTH PLAIN or AUTH LOGIN, whichever the server offers.
   Never without TLS: with smtp:// and a user, Send fails before connecting (mfInsecure).

   The recipients are all or none: if the server refuses one, the message is not sent to the
   others (mfRecipient, with the address at the start of Detail).

   Every failure is an EMail (unit mailkit.core). Each wait has a limit (ConnectTimeoutMs,
   IoTimeoutMs): for that long, whoever calls Send waits. *)
unit mailkit.smtp;

interface

uses
  SysUtils, StrUtils, Generics.Collections, Encoding.Base64, mailkit.core, mailkit.message, mailkit.connection;

type
  TMailSecurity = (msNone, msStartTls, msTls);

  TSmtpClient = class
  private
    FConnection: TMailConnection;
    FReplyText: string;
    FExtensions: TList<string>;
    FSecured: Boolean;
    FSignedInWith: string;
    function Reply: Int;
    function Ask(const Command: string): Int;
    procedure Greet;
    function Extension(const Name: string): string;
    function Offers(const Name: string): Boolean;
    procedure SignIn;
    procedure Dialogue(const Sender: string; Recipients: TList<string>; const Data: string);
  public
    Host: string;
    Port: Int;
    Security: TMailSecurity;
    User, Password: string;
    { a PEM file with more certificates to trust; the name the certificate must be for, when
      it is not Host }
    CaFile, TlsName: string;
    { what this machine calls itself in the greeting }
    HeloName: string;
    ConnectTimeoutMs, IoTimeoutMs: Int;
    constructor Create;
    { 'smtp://', 'smtp+starttls://' or 'smtps://', then [user[:password]@]host[:port]. User and
      password with %XX for what is not a letter, a digit or one of - . _ ~ (an @ is %40).
      Raises EMail (mfConfig), and changes nothing. }
    procedure Configure(const Url: string);
    { Raises EMail. }
    procedure Send(Message: TMailMessage);
    { The same with a text already composed: Data is headers and body, lines ended by CR LF. }
    procedure SendData(const Sender: string; Recipients: TList<string>; const Data: string);
    { Send without the exception. }
    function TrySend(Message: TMailMessage; out Fault: TMailFault; out Code: Int; out Detail: string): Boolean;
    { Of the last message sent: it went over TLS; how the client signed in ('PLAIN', 'LOGIN',
      '' when it did not). }
    property Secured: Boolean read FSecured;
    property SignedInWith: string read FSignedInWith;
  end;

implementation

const
  LineEnd = #13#10;

constructor TSmtpClient.Create;
begin
  inherited Create();
  FConnection := TMailConnection.Create();
  FReplyText := '';
  FExtensions := TList<string>.Create();
  FSecured := False;
  FSignedInWith := '';
  Host := '';
  Port := 25;
  Security := msNone;
  User := '';
  Password := '';
  CaFile := '';
  TlsName := '';
  HeloName := 'localhost';
  ConnectTimeoutMs := 5000;
  IoTimeoutMs := 5000;
end;

function HexValue(Digit: UInt8): Int;
begin
  if (Digit >= 48) and (Digit <= 57) then
    Exit(Digit - 48);
  if (Digit >= 65) and (Digit <= 70) then
    Exit(Digit - 55);
  if (Digit >= 97) and (Digit <= 102) then
    Exit(Digit - 87);
  Result := -1;
end;

{ %XX decoded; False for a % that is not followed by two hexadecimal digits. }
function PercentDecode(const Text: string; out Decoded: string): Boolean;
var
  Index, High, Low: Int;
  Builder: TStringBuilder;
begin
  Decoded := '';
  Builder := TStringBuilder.Create();
  Index := 0;
  while Index < Length(Text) do
  begin
    if Text[Index] = 37 then
    begin
      if Index + 2 >= Length(Text) then
        Exit(False);
      High := HexValue(Text[Index + 1]);
      Low := HexValue(Text[Index + 2]);
      if (High < 0) or (Low < 0) then
        Exit(False);
      Builder.AppendByte(UInt8(High * 16 + Low));
      Index := Index + 3;
    end
    else
    begin
      Builder.AppendByte(Text[Index]);
      Index := Index + 1;
    end;
  end;
  Decoded := Builder.ToString();
  Result := True;
end;

function IsHostName(const Text: string): Boolean;
var
  Index: Int;
  Fine: Boolean;
begin
  Result := (Text <> '') and (Length(Text) <= 253);
  for Index := 0 to Length(Text) - 1 do
  begin
    Fine := ((Text[Index] >= 48) and (Text[Index] <= 57)) or ((Text[Index] >= 65) and (Text[Index] <= 90))
      or ((Text[Index] >= 97) and (Text[Index] <= 122)) or (Text[Index] = 45) or (Text[Index] = 46)
      or (Text[Index] = 58);
    if not Fine then
      Exit(False);
  end;
end;

procedure TSmtpClient.Configure(const Url: string);
var
  Rest, Account, Place, PortText, NewUser, NewPassword, NewHost: string;
  NewSecurity: TMailSecurity;
  NewPort, Index, At, Colon, Closing: Int;
begin
  if Copy(Url, 0, 7) = 'smtp://' then
  begin
    NewSecurity := msNone;
    NewPort := 25;
    Rest := Copy(Url, 7, Length(Url) - 7);
  end
  else if Copy(Url, 0, 8) = 'smtps://' then
  begin
    NewSecurity := msTls;
    NewPort := 465;
    Rest := Copy(Url, 8, Length(Url) - 8);
  end
  else if Copy(Url, 0, 16) = 'smtp+starttls://' then
  begin
    NewSecurity := msStartTls;
    NewPort := 587;
    Rest := Copy(Url, 16, Length(Url) - 16);
  end
  else
    raise EMail.CreateFault(mfConfig, 0, 'the address must start with smtp://, smtp+starttls:// or smtps://');
  for Index := 0 to Length(Rest) - 1 do
    if (Rest[Index] <= 32) or (Rest[Index] > 126) or (Rest[Index] = 47) or (Rest[Index] = 63) or (Rest[Index] = 35) then
      raise EMail.CreateFault(mfConfig, 0, 'only [user[:password]@]host[:port] after the scheme');
  At := -1;
  for Index := 0 to Length(Rest) - 1 do
    if Rest[Index] = 64 then
      At := Index;
  NewUser := '';
  NewPassword := '';
  Place := Rest;
  if At >= 0 then
  begin
    Account := Copy(Rest, 0, At);
    Place := Copy(Rest, At + 1, Length(Rest) - At - 1);
    Colon := Pos(':', Account);
    if Colon >= 0 then
    begin
      if not PercentDecode(Copy(Account, Colon + 1, Length(Account) - Colon - 1), NewPassword) then
        raise EMail.CreateFault(mfConfig, 0, 'the password has a % that is not %XX');
      Account := Copy(Account, 0, Colon);
    end;
    if not PercentDecode(Account, NewUser) or (NewUser = '') then
      raise EMail.CreateFault(mfConfig, 0, 'the user is empty or has a % that is not %XX');
    if not MailHasNoControl(NewUser) or not MailHasNoControl(NewPassword) then
      raise EMail.CreateFault(mfConfig, 0, 'a control character in user or password');
  end;
  PortText := '';
  if (Place <> '') and (Place[0] = 91) then
  begin
    { an IPv6 address between square brackets }
    Closing := Pos(']', Place);
    if Closing < 0 then
      raise EMail.CreateFault(mfConfig, 0, 'the host has a [ and no ]');
    NewHost := Copy(Place, 1, Closing - 1);
    PortText := Copy(Place, Closing + 1, Length(Place) - Closing - 1);
    if (PortText <> '') and (PortText[0] <> 58) then
      raise EMail.CreateFault(mfConfig, 0, 'after ] only :port');
    if PortText <> '' then
      PortText := Copy(PortText, 1, Length(PortText) - 1)
    else
      PortText := '-';
  end
  else
  begin
    Colon := Pos(':', Place);
    NewHost := Place;
    PortText := '-';
    if Colon >= 0 then
    begin
      NewHost := Copy(Place, 0, Colon);
      PortText := Copy(Place, Colon + 1, Length(Place) - Colon - 1);
    end;
    if Pos(':', NewHost) >= 0 then
      raise EMail.CreateFault(mfConfig, 0, 'the name of the host is not valid');
  end;
  if not IsHostName(NewHost) then
    raise EMail.CreateFault(mfConfig, 0, 'the name of the host is not valid');
  if PortText <> '-' then
  begin
    NewPort := 0;
    if (PortText = '') or (Length(PortText) > 5) then
      NewPort := -1
    else
      for Index := 0 to Length(PortText) - 1 do
        if (NewPort >= 0) and (PortText[Index] >= 48) and (PortText[Index] <= 57) then
          NewPort := NewPort * 10 + (PortText[Index] - 48)
        else
          NewPort := -1;
    if (NewPort < 1) or (NewPort > 65535) then
      raise EMail.CreateFault(mfConfig, 0, 'the port is not a number from 1 to 65535');
  end;
  Host := NewHost;
  Port := NewPort;
  Security := NewSecurity;
  User := NewUser;
  Password := NewPassword;
end;

(* One reply, also over several lines ("250-..." then "250 ..."): its code. The text of the
   lines stays in FReplyText, one per line. *)
function TSmtpClient.Reply: Int;
var
  Line: string;
  Index, Code, Lines: Int;
  Continues: Boolean;
  Builder: TStringBuilder;
begin
  Result := 0;
  Lines := 0;
  Builder := TStringBuilder.Create();
  repeat
    Line := FConnection.ReadLine();
    Lines := Lines + 1;
    if (Length(Line) < 3) or (Lines > 100) then
      raise EMail.CreateFault(mfProtocol, 0, Line);
    Code := 0;
    for Index := 0 to 2 do
      if (Line[Index] >= 48) and (Line[Index] <= 57) then
        Code := Code * 10 + (Line[Index] - 48)
      else
        raise EMail.CreateFault(mfProtocol, 0, Line);
    if (Length(Line) > 3) and (Line[3] <> 32) and (Line[3] <> 45) then
      raise EMail.CreateFault(mfProtocol, 0, Line);
    if (Lines > 1) and (Code <> Result) then
      raise EMail.CreateFault(mfProtocol, 0, Line);
    Result := Code;
    Continues := (Length(Line) > 3) and (Line[3] = 45);
    if Lines > 1 then
      Builder.Append(#10);
    if Length(Line) > 4 then
      Builder.Append(Copy(Line, 4, Length(Line) - 4));
  until not Continues;
  FReplyText := Builder.ToString();
  if Result < 200 then
    raise EMail.CreateFault(mfProtocol, Result, FReplyText);
end;

function TSmtpClient.Ask(const Command: string): Int;
begin
  FConnection.Put(Command + LineEnd);
  Result := Reply();
end;

{ What the server said about itself after EHLO: 'STARTTLS', 'AUTH PLAIN LOGIN', 'SIZE 1000'. }
procedure TSmtpClient.Greet;
var
  Code, Start, Finish: Int;
begin
  FExtensions := TList<string>.Create();
  Code := Ask('EHLO ' + HeloName);
  if Code <> 250 then
  begin
    { a server from before the extensions: enough when nothing more is asked of it }
    if (Security <> msNone) or (User <> '') then
      raise EMail.CreateFault(mfGreeting, Code, FReplyText);
    Code := Ask('HELO ' + HeloName);
    if Code <> 250 then
      raise EMail.CreateFault(mfGreeting, Code, FReplyText);
    Exit;
  end;
  { the first line is the name of the server }
  Start := Pos(#10, FReplyText);
  while Start >= 0 do
  begin
    Start := Start + 1;
    Finish := Start;
    while (Finish < Length(FReplyText)) and (FReplyText[Finish] <> 10) do
      Finish := Finish + 1;
    FExtensions.Add(UpperCase(Trim(Copy(FReplyText, Start, Finish - Start))));
    if Finish >= Length(FReplyText) then
      Start := -1
    else
      Start := Finish;
  end;
end;

{ The line of an extension, name included; '' when the server did not name it. }
function TSmtpClient.Extension(const Name: string): string;
var
  Index: Int;
begin
  Result := '';
  for Index := 0 to FExtensions.Count - 1 do
    if (FExtensions[Index] = Name) or (Copy(FExtensions[Index], 0, Length(Name) + 1) = Name + ' ')
      or (Copy(FExtensions[Index], 0, Length(Name) + 1) = Name + '=') then
      Exit(FExtensions[Index]);
end;

function TSmtpClient.Offers(const Name: string): Boolean;
begin
  Result := Extension(Name) <> '';
end;

procedure TSmtpClient.SignIn;
var
  Ways: string;
  Code: Int;
  Secret: TStringBuilder;
begin
  { "AUTH PLAIN LOGIN", and from old servers "AUTH=PLAIN LOGIN" }
  Ways := ' ' + ReplaceAll(Copy(Extension('AUTH'), 4, Length(Extension('AUTH'))), '=', ' ') + ' ';
  if Pos(' PLAIN ', Ways) >= 0 then
  begin
    Secret := TStringBuilder.Create();
    Secret.AppendByte(0);
    Secret.Append(User);
    Secret.AppendByte(0);
    Secret.Append(Password);
    Code := Ask('AUTH PLAIN ' + Base64Encode(Secret.ToString()));
    if Code <> 235 then
      raise EMail.CreateFault(mfAuthRefused, Code, FReplyText);
    FSignedInWith := 'PLAIN';
  end
  else if Pos(' LOGIN ', Ways) >= 0 then
  begin
    Code := Ask('AUTH LOGIN');
    if Code = 334 then
      Code := Ask(Base64Encode(User));
    if Code = 334 then
      Code := Ask(Base64Encode(Password));
    if Code <> 235 then
      raise EMail.CreateFault(mfAuthRefused, Code, FReplyText);
    FSignedInWith := 'LOGIN';
  end
  else
    raise EMail.CreateFault(mfAuthUnsupported, 0, Trim(Ways));
end;

procedure TSmtpClient.Dialogue(const Sender: string; Recipients: TList<string>; const Data: string);
var
  Code, Index, Position: Int;
  Limit: Int64;
  Size, Stuffed: string;
begin
  FConnection.ConnectTimeoutMs := ConnectTimeoutMs;
  FConnection.IoTimeoutMs := IoTimeoutMs;
  FConnection.Open(Host, Port);
  if Security = msTls then
    FConnection.StartTls(CaFile, TlsName);
  Code := Reply();
  if Code <> 220 then
    raise EMail.CreateFault(mfGreeting, Code, FReplyText);
  Greet();
  if Security = msStartTls then
  begin
    if not Offers('STARTTLS') then
      raise EMail.CreateFault(mfNoStartTls, 0, '');
    Code := Ask('STARTTLS');
    if Code <> 220 then
      raise EMail.CreateFault(mfNoStartTls, Code, FReplyText);
    { anything already here came in clear: it must not be read as if it came over TLS }
    if FConnection.Pending() then
      raise EMail.CreateFault(mfProtocol, 0, 'text after the reply to STARTTLS');
    FConnection.StartTls(CaFile, TlsName);
    { what the server said before TLS does not count any more }
    Greet();
  end;
  FSecured := FConnection.Secure();
  if User <> '' then
    SignIn();
  Size := Extension('SIZE');
  if Length(Size) > 5 then
  begin
    Limit := StrToInt64Def(Trim(Copy(Size, 5, Length(Size) - 5)), 0);
    if (Limit > 0) and (Length(Data) > Limit) then
      raise EMail.CreateFault(mfTooLarge, 0, IntToStr(Length(Data)) + ' bytes, the server accepts ' + IntToStr(Limit));
  end;
  Code := Ask('MAIL FROM:<' + Sender + '>');
  if Code <> 250 then
    raise EMail.CreateFault(mfSender, Code, FReplyText);
  for Index := 0 to Recipients.Count - 1 do
  begin
    Code := Ask('RCPT TO:<' + Recipients[Index] + '>');
    if (Code <> 250) and (Code <> 251) then
      raise EMail.CreateFault(mfRecipient, Code, Recipients[Index] + ' ' + FReplyText);
  end;
  Code := Ask('DATA');
  if Code <> 354 then
    raise EMail.CreateFault(mfData, Code, FReplyText);
  { a line that is a dot alone would end the message: a dot at the start of a line is doubled }
  Stuffed := ReplaceAll(Data, LineEnd + '.', LineEnd + '..');
  if (Stuffed <> '') and (Stuffed[0] = 46) then
    Stuffed := '.' + Stuffed;
  Position := Length(Stuffed);
  if (Position < 2) or (Stuffed[Position - 2] <> 13) or (Stuffed[Position - 1] <> 10) then
    Stuffed := Stuffed + LineEnd;
  FConnection.Put(Stuffed);
  Code := Ask('.');
  if Code <> 250 then
    raise EMail.CreateFault(mfData, Code, FReplyText);
end;

procedure TSmtpClient.SendData(const Sender: string; Recipients: TList<string>; const Data: string);
var
  Index: Int;
begin
  FSecured := False;
  FSignedInWith := '';
  if Host = '' then
    raise EMail.CreateFault(mfConfig, 0, 'no host');
  if (HeloName = '') or not MailIsPrintableAscii(HeloName) or (Pos(' ', HeloName) >= 0) then
    raise EMail.CreateFault(mfConfig, 0, 'the name for the greeting is not valid');
  if (User <> '') and (Security = msNone) then
    raise EMail.CreateFault(mfInsecure, 0, '');
  if not MailAddressOk(Sender) then
    raise EMail.CreateFault(mfAddress, 0, Sender);
  if Recipients.Count = 0 then
    raise EMail.CreateFault(mfMessage, 0, 'recipients');
  for Index := 0 to Recipients.Count - 1 do
    if not MailAddressOk(Recipients[Index]) then
      raise EMail.CreateFault(mfAddress, 0, Recipients[Index]);
  try
    Dialogue(Sender, Recipients, Data);
    try
      FConnection.Put('QUIT' + LineEnd);
    except
      on Late: Exception do
        Index := 0; { the message was already accepted }
    end;
  finally
    FConnection.Shut();
  end;
end;

procedure TSmtpClient.Send(Message: TMailMessage);
begin
  SendData(Message.From, Message.Recipients(), Message.Compose());
end;

function TSmtpClient.TrySend(Message: TMailMessage; out Fault: TMailFault; out Code: Int; out Detail: string): Boolean;
begin
  Fault := mfNone;
  Code := 0;
  Detail := '';
  Result := False;
  try
    Send(Message);
    Result := True;
  except
    on Problem: EMail do
    begin
      Fault := Problem.Fault;
      Code := Problem.Code;
      Detail := Problem.Detail;
    end;
  end;
end;

end.
