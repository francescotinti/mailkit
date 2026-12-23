(* A message of mail, and its text as it travels (RFC 5322 and MIME).

     Message := TMailMessage.Create();
     Message.From := 'shop@example.com';
     Message.FromName := 'The shop';
     Message.AddTo('ada@example.com');
     Message.Subject := 'Your order';
     Message.Text := 'Thank you.';
     Message.Html := '<p>Thank you.</p>';
     Message.Attach('order.pdf', 'application/pdf', Bytes);
     Wire := Message.Compose();

   What the text looks like depends on what the message has: a text alone is text/plain; a text
   and an HTML page are multipart/alternative, the text first (a reader shows the last part it
   understands); attachments make it multipart/mixed. Every part travels in base64, so no line
   is too long and none begins with a dot.

   Against the injection of headers: an address is refused unless it is plain (MailAddressOk),
   a subject or a name with a control character is refused, and what is not ASCII goes in
   encoded words (RFC 2047). The recipients in Bcc are in Recipients, not in the text.

   Whether an address is one that exists, or is written the way people write them, is not
   decided here: MailAddressOk only says that it can travel without harm. *)
unit mailkit.message;

interface

uses
  SysUtils, StrUtils, Generics.Collections, DateUtils, Encoding.Base64, mailkit.core;

type
  TMailAttachment = class
  public
    Name, ContentType, Content: string;
  end;

  TMailMessage = class
  private
    FTo, FCc, FBcc: TList<string>;
    FAttachments: TList<TMailAttachment>;
    procedure AddAddress(List: TList<string>; const Address: string);
    function AddressLine(const Header: string; List: TList<string>): string;
  public
    From, FromName, ReplyTo, Subject, Text, Html: string;
    { What Compose would choose by itself, said by the caller (the tests do): the moment, in
      seconds from 1970 (0: now); the identifier without the angle brackets ('': a random one
      at the domain of From); the start of the boundaries ('': random). }
    Moment: Int64;
    MessageId, Boundary: string;
    constructor Create;
    { Each raises EMail (mfAddress) for an address that cannot travel. }
    procedure AddTo(const Address: string);
    procedure AddCc(const Address: string);
    procedure AddBcc(const Address: string);
    { Content is the bytes of the file. A content type that is not "type/subtype" becomes
      application/octet-stream. }
    procedure Attach(const Name, ContentType, Content: string);
    function AttachmentCount: Int;
    { Raises EMail when the message cannot be sent as it is: mfAddress, or mfMessage with the
      part in Detail ('from', 'recipients', 'subject', 'name', 'body'). }
    procedure Check;
    { Headers and body, every line ended by CR LF. Calls Check. }
    function Compose: string;
    { Everyone the message goes to (To, Cc, Bcc), each once. }
    function Recipients: TList<string>;
  end;

{ An address that can be written in a header and in the dialogue as it is: something@something,
  printable ASCII, no space and none of < > ( ) [ ] , ; : \ ", at most 254 bytes. }
function MailAddressOk(const Address: string): Boolean;
{ A header value that is not ASCII, as encoded words of RFC 2047 (UTF-8, base64), folded. }
function MailEncodeWords(const Text: string): string;
{ Base64 in lines of 76 characters, each ended by CR LF. }
function MailWrappedBase64(const Bytes: string): string;
{ "Wed, 9 Dec 2026 08:30:15 +0000" }
function MailDate(UnixSeconds: Int64): string;

implementation

const
  LineEnd = #13#10;

function MailAddressOk(const Address: string): Boolean;
const
  Forbidden = '<>()[],;:\"';
var
  Index, At: Int;
begin
  Result := False;
  if (Length(Address) < 3) or (Length(Address) > 254) then
    Exit;
  At := -1;
  for Index := 0 to Length(Address) - 1 do
  begin
    if (Address[Index] <= 32) or (Address[Index] > 126) then
      Exit;
    if Pos(Copy(Address, Index, 1), Forbidden) >= 0 then
      Exit;
    if Address[Index] = 64 then
    begin
      if At >= 0 then
        Exit;
      At := Index;
    end;
  end;
  Result := (At > 0) and (At < Length(Address) - 1);
end;

function MailWrappedBase64(const Bytes: string): string;
var
  Encoded: string;
  Builder: TStringBuilder;
  Position: Int;
begin
  Encoded := Base64Encode(Bytes);
  Builder := TStringBuilder.Create();
  Position := 0;
  while Position < Length(Encoded) do
  begin
    Builder.Append(Copy(Encoded, Position, 76));
    Builder.Append(LineEnd);
    Position := Position + 76;
  end;
  Result := Builder.ToString();
end;

(* Words of at most 45 bytes of text, cut between one UTF-8 character and the next. *)
function MailEncodeWords(const Text: string): string;
var
  Position, Start: Int;
begin
  Result := '';
  Start := 0;
  Position := 0;
  while Position < Length(Text) do
  begin
    Position := Position + 1;
    while (Position < Length(Text)) and ((Text[Position] and 192) = 128) do
      Position := Position + 1;
    if (Position - Start >= 42) or (Position >= Length(Text)) then
    begin
      if Result <> '' then
        Result := Result + LineEnd + ' ';
      Result := Result + '=?UTF-8?B?' + Base64Encode(Copy(Text, Start, Position - Start)) + '?=';
      Start := Position;
    end;
  end;
end;

function HeaderText(const Text: string): string;
begin
  if MailIsPrintableAscii(Text) then
    Result := Text
  else
    Result := MailEncodeWords(Text);
end;

{ The name of a person before an address: quoted when it is ASCII, encoded when it is not. }
function DisplayName(const Name: string): string;
var
  Index: Int;
  Builder: TStringBuilder;
begin
  if not MailIsPrintableAscii(Name) then
    Exit(MailEncodeWords(Name));
  Builder := TStringBuilder.Create();
  Builder.Append('"');
  for Index := 0 to Length(Name) - 1 do
  begin
    if (Name[Index] = 34) or (Name[Index] = 92) then
      Builder.Append('\');
    Builder.AppendByte(Name[Index]);
  end;
  Builder.Append('"');
  Result := Builder.ToString();
end;

function TwoDigits(Value: Int64): string;
begin
  Result := IntToStr(Value);
  if Length(Result) < 2 then
    Result := '0' + Result;
end;

function MailDate(UnixSeconds: Int64): string;
const
  DayNames = 'SunMonTueWedThuFriSat';
  MonthNames = 'JanFebMarAprMayJunJulAugSepOctNovDec';
var
  Days, Rest, Shifted, Era, DayOfEra, YearOfEra, DayOfYear, MonthPart, Year, Month, Day: Int64;
begin
  Days := UnixSeconds div 86400;
  Rest := UnixSeconds - Days * 86400;
  { the days of the civil calendar, counted from the first of March of the year 0 }
  Shifted := Days + 719468;
  Era := Shifted div 146097;
  DayOfEra := Shifted - Era * 146097;
  YearOfEra := (DayOfEra - DayOfEra div 1460 + DayOfEra div 36524 - DayOfEra div 146096) div 365;
  DayOfYear := DayOfEra - (365 * YearOfEra + YearOfEra div 4 - YearOfEra div 100);
  MonthPart := (5 * DayOfYear + 2) div 153;
  Day := DayOfYear - (153 * MonthPart + 2) div 5 + 1;
  if MonthPart < 10 then
    Month := MonthPart + 3
  else
    Month := MonthPart - 9;
  Year := YearOfEra + Era * 400;
  if Month <= 2 then
    Year := Year + 1;
  { the first of January 1970 was a Thursday }
  Result := Copy(DayNames, Int(((Days + 4) mod 7) * 3), 3) + ', ' + IntToStr(Day) + ' '
    + Copy(MonthNames, Int((Month - 1) * 3), 3) + ' ' + IntToStr(Year) + ' '
    + TwoDigits(Rest div 3600) + ':' + TwoDigits((Rest mod 3600) div 60) + ':' + TwoDigits(Rest mod 60) + ' +0000';
end;

{ One part with a text in it. }
function TextPart(const ContentType, Content: string): string;
begin
  Result := 'Content-Type: ' + ContentType + '; charset=utf-8' + LineEnd
    + 'Content-Transfer-Encoding: base64' + LineEnd
    + LineEnd
    + MailWrappedBase64(Content);
end;

function IsContentType(const Text: string): Boolean;
var
  Index, Slash: Int;
  Letter: Boolean;
begin
  Result := False;
  Slash := -1;
  for Index := 0 to Length(Text) - 1 do
  begin
    Letter := ((Text[Index] >= 48) and (Text[Index] <= 57)) or ((Text[Index] >= 65) and (Text[Index] <= 90))
      or ((Text[Index] >= 97) and (Text[Index] <= 122)) or (Text[Index] = 43) or (Text[Index] = 45) or (Text[Index] = 46);
    if Text[Index] = 47 then
    begin
      if Slash >= 0 then
        Exit;
      Slash := Index;
    end
    else if not Letter then
      Exit;
  end;
  Result := (Slash > 0) and (Slash < Length(Text) - 1) and (Length(Text) <= 100);
end;

(* The name of a file as a reader of mail may show it: no folder, no quote, no control
   character. *)
function SafeFileName(const Name: string): string;
var
  Index: Int;
  Builder: TStringBuilder;
begin
  Builder := TStringBuilder.Create();
  for Index := 0 to Length(Name) - 1 do
    if (Name[Index] < 32) or (Name[Index] = 127) or (Name[Index] = 34) or (Name[Index] = 47) or (Name[Index] = 92) then
      Builder.Append('_')
    else
      Builder.AppendByte(Name[Index]);
  Result := Builder.ToString();
  if Length(Result) > 200 then
    Result := Copy(Result, 0, 200);
  if (Result = '') or (Result = '.') or (Result = '..') then
    Result := 'attachment';
end;

(* filename="..." for a reader that knows only ASCII, and for a name that is not ASCII also
   filename*=UTF-8''... (RFC 2231), which the others read. *)
function FileNameParameters(const Name: string): string;
const
  Digits = '0123456789ABCDEF';
var
  Index: Int;
  Plain, Encoded: TStringBuilder;
  Unreserved: Boolean;
begin
  if MailIsPrintableAscii(Name) then
    Exit('filename="' + Name + '"');
  Plain := TStringBuilder.Create();
  Encoded := TStringBuilder.Create();
  for Index := 0 to Length(Name) - 1 do
  begin
    Unreserved := ((Name[Index] >= 48) and (Name[Index] <= 57)) or ((Name[Index] >= 65) and (Name[Index] <= 90))
      or ((Name[Index] >= 97) and (Name[Index] <= 122)) or (Name[Index] = 45) or (Name[Index] = 46) or (Name[Index] = 95);
    if Unreserved then
      Encoded.AppendByte(Name[Index])
    else
    begin
      Encoded.Append('%');
      Encoded.Append(Copy(Digits, Name[Index] shr 4, 1));
      Encoded.Append(Copy(Digits, Name[Index] and 15, 1));
    end;
    if (Name[Index] >= 32) and (Name[Index] <= 126) then
      Plain.AppendByte(Name[Index])
    else if (Name[Index] and 192) <> 128 then
      Plain.Append('_');
  end;
  Result := 'filename="' + Plain.ToString() + '";' + LineEnd + ' filename*=UTF-8''''' + Encoded.ToString();
end;

constructor TMailMessage.Create;
begin
  inherited Create();
  FTo := TList<string>.Create();
  FCc := TList<string>.Create();
  FBcc := TList<string>.Create();
  FAttachments := TList<TMailAttachment>.Create();
  From := '';
  FromName := '';
  ReplyTo := '';
  Subject := '';
  Text := '';
  Html := '';
  Moment := 0;
  MessageId := '';
  Boundary := '';
end;

procedure TMailMessage.AddAddress(List: TList<string>; const Address: string);
begin
  if not MailAddressOk(Address) then
    raise EMail.CreateFault(mfAddress, 0, Address);
  List.Add(Address);
end;

procedure TMailMessage.AddTo(const Address: string);
begin
  AddAddress(FTo, Address);
end;

procedure TMailMessage.AddCc(const Address: string);
begin
  AddAddress(FCc, Address);
end;

procedure TMailMessage.AddBcc(const Address: string);
begin
  AddAddress(FBcc, Address);
end;

procedure TMailMessage.Attach(const Name, ContentType, Content: string);
var
  Attachment: TMailAttachment;
begin
  Attachment := TMailAttachment.Create();
  Attachment.Name := SafeFileName(Name);
  if IsContentType(ContentType) then
    Attachment.ContentType := ContentType
  else
    Attachment.ContentType := 'application/octet-stream';
  Attachment.Content := Content;
  FAttachments.Add(Attachment);
end;

function TMailMessage.AttachmentCount: Int;
begin
  Result := FAttachments.Count;
end;

function TMailMessage.Recipients: TList<string>;
var
  Seen: string;
  procedure Take(List: TList<string>);
  var
    Index: Int;
  begin
    for Index := 0 to List.Count - 1 do
      if Pos(#10 + LowerCase(List[Index]) + #10, Seen) < 0 then
      begin
        Seen := Seen + LowerCase(List[Index]) + #10;
        Result.Add(List[Index]);
      end;
  end;
begin
  Result := TList<string>.Create();
  Seen := #10;
  Take(FTo);
  Take(FCc);
  Take(FBcc);
end;

procedure TMailMessage.Check;
begin
  if not MailAddressOk(From) then
    raise EMail.CreateFault(mfAddress, 0, From);
  if (ReplyTo <> '') and not MailAddressOk(ReplyTo) then
    raise EMail.CreateFault(mfAddress, 0, ReplyTo);
  if FTo.Count + FCc.Count + FBcc.Count = 0 then
    raise EMail.CreateFault(mfMessage, 0, 'recipients');
  if not MailHasNoControl(Subject) then
    raise EMail.CreateFault(mfMessage, 0, 'subject');
  if not MailHasNoControl(FromName) then
    raise EMail.CreateFault(mfMessage, 0, 'name');
  if (Text = '') and (Html = '') then
    raise EMail.CreateFault(mfMessage, 0, 'body');
  if (MessageId <> '') and not MailAddressOk(MessageId) then
    raise EMail.CreateFault(mfMessage, 0, 'identifier');
  if (Boundary <> '') and not MailIsPrintableAscii(Boundary) then
    raise EMail.CreateFault(mfMessage, 0, 'boundary');
end;

{ "To: <a@x>,\r\n <b@y>\r\n"; '' for an empty list. }
function TMailMessage.AddressLine(const Header: string; List: TList<string>): string;
var
  Index: Int;
begin
  Result := '';
  if List.Count = 0 then
    Exit;
  Result := Header + ': ';
  for Index := 0 to List.Count - 1 do
  begin
    if Index > 0 then
      Result := Result + ',' + LineEnd + ' ';
    Result := Result + '<' + List[Index] + '>';
  end;
  Result := Result + LineEnd;
end;

function TMailMessage.Compose: string;
var
  Seconds: Int64;
  Identifier, Mark, Inner, Outer, Body, Sender: string;
  Index: Int;
  Builder: TStringBuilder;
begin
  Check();
  Seconds := Moment;
  if Seconds = 0 then
    Seconds := InstantNow().ToUnixMillis() div 1000;
  Identifier := MessageId;
  if Identifier = '' then
    Identifier := MailRandomHex(16) + '@' + Copy(From, Pos('@', From) + 1, Length(From));
  Mark := Boundary;
  if Mark = '' then
    Mark := MailRandomHex(12);
  Inner := '=_alt_' + Mark;
  Outer := '=_mix_' + Mark;
  if Html = '' then
    Body := TextPart('text/plain', Text)
  else if Text = '' then
    Body := TextPart('text/html', Html)
  else
    Body := 'Content-Type: multipart/alternative; boundary="' + Inner + '"' + LineEnd
      + LineEnd
      + '--' + Inner + LineEnd + TextPart('text/plain', Text)
      + '--' + Inner + LineEnd + TextPart('text/html', Html)
      + '--' + Inner + '--' + LineEnd;
  if FAttachments.Count > 0 then
  begin
    Builder := TStringBuilder.Create();
    Builder.Append('Content-Type: multipart/mixed; boundary="' + Outer + '"' + LineEnd + LineEnd);
    Builder.Append('--' + Outer + LineEnd);
    Builder.Append(Body);
    for Index := 0 to FAttachments.Count - 1 do
    begin
      Builder.Append('--' + Outer + LineEnd);
      Builder.Append('Content-Type: ' + FAttachments[Index].ContentType + LineEnd);
      Builder.Append('Content-Disposition: attachment;' + LineEnd + ' ' + FileNameParameters(FAttachments[Index].Name) + LineEnd);
      Builder.Append('Content-Transfer-Encoding: base64' + LineEnd + LineEnd);
      Builder.Append(MailWrappedBase64(FAttachments[Index].Content));
    end;
    Builder.Append('--' + Outer + '--' + LineEnd);
    Body := Builder.ToString();
  end;
  Sender := '<' + From + '>';
  if FromName <> '' then
    Sender := DisplayName(FromName) + ' ' + Sender;
  Result := 'Date: ' + MailDate(Seconds) + LineEnd
    + 'From: ' + Sender + LineEnd
    + AddressLine('To', FTo)
    + AddressLine('Cc', FCc);
  if ReplyTo <> '' then
    Result := Result + 'Reply-To: <' + ReplyTo + '>' + LineEnd;
  Result := Result
    + 'Subject: ' + HeaderText(Subject) + LineEnd
    + 'Message-ID: <' + Identifier + '>' + LineEnd
    + 'MIME-Version: 1.0' + LineEnd
    + Body;
end;

end.
