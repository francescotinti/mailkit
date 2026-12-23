(* What the units of mailkit share: the error, with its parts, and a few small functions.

   An error is an EMail. Fault says what went wrong, with a name that does not change
   (MailFaultName), so a program can decide what to do and write the text in its own language;
   Code is the reply of the server when there is one (550), Detail what the server or the TLS
   said, cut and made printable: it is for a log, not for whoever is waiting for the page. *)
unit mailkit.core;

interface

uses
  SysUtils, StrUtils, Math, DateUtils;

type
  TMailFault = (
    mfNone,
    mfAddress,          { an address that cannot go in a message as it is }
    mfMessage,          { a message that cannot be composed: Detail says which part }
    mfConfig,           { the settings of the client: Detail says which }
    mfInsecure,         { a password and no TLS: nothing was sent }
    mfResolve,          { the name of the host is not known }
    mfConnect,          { nobody answers, or the connection fell }
    mfTimeout,          { the server did not answer in time }
    mfTls,              { the handshake failed: certificate, name, version }
    mfNoStartTls,       { STARTTLS was asked for and the server does not offer it }
    mfProtocol,         { a reply that is not SMTP }
    mfGreeting,         { the server refused the greeting }
    mfAuthUnsupported,  { the server offers no way of signing in that this client knows }
    mfAuthRefused,      { user or password refused }
    mfSender,           { the sender was refused }
    mfRecipient,        { a recipient was refused: Detail starts with its address }
    mfTooLarge,         { larger than the server says it accepts }
    mfData);            { the message was refused }

  EMail = class(Exception)
  public
    Fault: TMailFault;
    Code: Int;
    Detail: string;
    constructor CreateFault(AFault: TMailFault; ACode: Int; const ADetail: string);
  end;

{ 'address', 'message', 'config', 'insecure', 'resolve', 'connect', 'timeout', 'tls', 'starttls',
  'protocol', 'greeting', 'auth.unsupported', 'auth.refused', 'sender', 'recipient', 'size',
  'data'; '' for mfNone. }
function MailFaultName(Fault: TMailFault): string;
{ A sentence in English for each. }
function MailFaultText(Fault: TMailFault): string;
{ Twice Count hexadecimal digits from the random numbers of the system (from the clock, if the
  system gives none: they are for boundaries and identifiers, not for secrets). }
function MailRandomHex(Count: Int): string;
{ Only bytes from 32 to 126. }
function MailIsPrintableAscii(const Text: string): Boolean;
{ No byte below 32, and no 127. }
function MailHasNoControl(const Text: string): Boolean;
{ Text with every byte that is not printable ASCII replaced by '?', at most Most bytes. }
function MailPrintable(const Text: string; Most: Int): string;

implementation

constructor EMail.CreateFault(AFault: TMailFault; ACode: Int; const ADetail: string);
var
  Text: string;
begin
  Fault := AFault;
  Code := ACode;
  Detail := MailPrintable(ADetail, 300);
  Text := MailFaultText(AFault);
  if ACode > 0 then
    Text := Text + ' (' + IntToStr(ACode) + ')';
  if Detail <> '' then
    Text := Text + ': ' + Detail;
  inherited Create(Text);
end;

function MailFaultName(Fault: TMailFault): string;
begin
  case Fault of
    mfAddress: Result := 'address';
    mfMessage: Result := 'message';
    mfConfig: Result := 'config';
    mfInsecure: Result := 'insecure';
    mfResolve: Result := 'resolve';
    mfConnect: Result := 'connect';
    mfTimeout: Result := 'timeout';
    mfTls: Result := 'tls';
    mfNoStartTls: Result := 'starttls';
    mfProtocol: Result := 'protocol';
    mfGreeting: Result := 'greeting';
    mfAuthUnsupported: Result := 'auth.unsupported';
    mfAuthRefused: Result := 'auth.refused';
    mfSender: Result := 'sender';
    mfRecipient: Result := 'recipient';
    mfTooLarge: Result := 'size';
    mfData: Result := 'data';
  else
    Result := '';
  end;
end;

function MailFaultText(Fault: TMailFault): string;
begin
  case Fault of
    mfAddress: Result := 'not an address that can go in a message';
    mfMessage: Result := 'the message cannot be composed';
    mfConfig: Result := 'wrong settings';
    mfInsecure: Result := 'a password is not sent without TLS';
    mfResolve: Result := 'the name of the host is not known';
    mfConnect: Result := 'no connection';
    mfTimeout: Result := 'the server did not answer in time';
    mfTls: Result := 'the TLS handshake failed';
    mfNoStartTls: Result := 'the server does not offer STARTTLS';
    mfProtocol: Result := 'not a reply of an SMTP server';
    mfGreeting: Result := 'the server refused the greeting';
    mfAuthUnsupported: Result := 'the server offers no way of signing in that is known here';
    mfAuthRefused: Result := 'user or password refused';
    mfSender: Result := 'the sender was refused';
    mfRecipient: Result := 'a recipient was refused';
    mfTooLarge: Result := 'the message is larger than the server accepts';
    mfData: Result := 'the message was refused';
  else
    Result := '';
  end;
end;

function MailRandomHex(Count: Int): string;
const
  Digits = '0123456789abcdef';
var
  Buffer: array[0..63] of UInt8;
  Index, Wanted: Int;
  Clock: Int64;
  Builder: TStringBuilder;
begin
  Wanted := Count;
  if Wanted > 64 then
    Wanted := 64;
  if Wanted < 1 then
    Exit('');
  if not SecureRandomBytes(@Buffer[0], Wanted) then
  begin
    Clock := InstantNow().ToUnixMillis();
    for Index := 0 to Wanted - 1 do
    begin
      Clock := (Clock * 6364136223846793005 + 1442695040888963407) and $7FFFFFFFFFFFFFFF;
      Buffer[Index] := UInt8((Clock shr 24) and 255);
    end;
  end;
  Builder := TStringBuilder.Create();
  for Index := 0 to Wanted - 1 do
  begin
    Builder.Append(Copy(Digits, Buffer[Index] shr 4, 1));
    Builder.Append(Copy(Digits, Buffer[Index] and 15, 1));
  end;
  Result := Builder.ToString();
end;

function MailIsPrintableAscii(const Text: string): Boolean;
var
  Index: Int;
begin
  Result := True;
  for Index := 0 to Length(Text) - 1 do
    if (Text[Index] < 32) or (Text[Index] > 126) then
      Exit(False);
end;

function MailHasNoControl(const Text: string): Boolean;
var
  Index: Int;
begin
  Result := True;
  for Index := 0 to Length(Text) - 1 do
    if (Text[Index] < 32) or (Text[Index] = 127) then
      Exit(False);
end;

function MailPrintable(const Text: string; Most: Int): string;
var
  Index, Count: Int;
  Builder: TStringBuilder;
begin
  Count := Length(Text);
  if Count > Most then
    Count := Most;
  Builder := TStringBuilder.Create();
  for Index := 0 to Count - 1 do
    if (Text[Index] < 32) or (Text[Index] > 126) then
      Builder.Append('?')
    else
      Builder.AppendByte(Text[Index]);
  Result := Builder.ToString();
end;

end.
