unit mailkit.message.tests;

interface

uses
  blaise.testing, SysUtils, StrUtils, Generics.Collections, Encoding.Base64, mailkit.core, mailkit.message;

type
  TMailMessageTests = class(TTestCase)
  private
    function NewMessage: TMailMessage;
    function FaultOfAddress(const Address: string): string;
    function FaultOfCheck(Message: TMailMessage): string;
  published
    procedure TestTheDate;
    procedure TestATextAlone;
    procedure TestTextAndHtml;
    procedure TestHtmlAlone;
    procedure TestAttachments;
    procedure TestWhatIsNotAscii;
    procedure TestTheRecipients;
    procedure TestAddressesThatCannotTravel;
    procedure TestAMessageThatCannotBeComposed;
    procedure TestWhatComposeChoosesByItself;
  end;

implementation

const
  LineEnd = #13#10;

function TMailMessageTests.NewMessage: TMailMessage;
begin
  Result := TMailMessage.Create();
  Result.From := 'shop@example.com';
  Result.AddTo('ada@example.com');
  Result.Subject := 'Your order';
  Result.Text := 'Thank you.';
  Result.Moment := 1796805015;
  Result.MessageId := 'one@example.com';
  Result.Boundary := 'here';
end;

function TMailMessageTests.FaultOfAddress(const Address: string): string;
var
  Message: TMailMessage;
begin
  Message := TMailMessage.Create();
  Result := '';
  try
    Message.AddTo(Address);
  except
    on Problem: EMail do
      Result := MailFaultName(Problem.Fault);
  end;
end;

function TMailMessageTests.FaultOfCheck(Message: TMailMessage): string;
begin
  Result := '';
  try
    Message.Compose();
  except
    on Problem: EMail do
      Result := MailFaultName(Problem.Fault) + ' ' + Problem.Detail;
  end;
end;

procedure TMailMessageTests.TestTheDate;
begin
  AssertEquals('Thu, 1 Jan 1970 00:00:00 +0000', MailDate(0));
  AssertEquals('Wed, 9 Dec 2026 08:30:15 +0000', MailDate(1796805015));
  AssertEquals('Tue, 29 Feb 2028 23:59:59 +0000', MailDate(1835481599));
  AssertEquals('Wed, 1 Mar 2028 00:00:00 +0000', MailDate(1835481600));
  AssertEquals('Fri, 31 Dec 1999 23:59:59 +0000', MailDate(946684799));
end;

procedure TMailMessageTests.TestATextAlone;
begin
  AssertEquals('Date: Wed, 9 Dec 2026 08:30:15 +0000' + LineEnd
    + 'From: <shop@example.com>' + LineEnd
    + 'To: <ada@example.com>' + LineEnd
    + 'Subject: Your order' + LineEnd
    + 'Message-ID: <one@example.com>' + LineEnd
    + 'MIME-Version: 1.0' + LineEnd
    + 'Content-Type: text/plain; charset=utf-8' + LineEnd
    + 'Content-Transfer-Encoding: base64' + LineEnd
    + LineEnd
    + 'VGhhbmsgeW91Lg==' + LineEnd, NewMessage().Compose());
end;

procedure TMailMessageTests.TestTextAndHtml;
var
  Message: TMailMessage;
  Wire: string;
begin
  Message := NewMessage();
  Message.Html := '<p>Thank you.</p>';
  Message.FromName := 'The shop';
  Message.ReplyTo := 'help@example.com';
  Message.AddCc('bob@example.com');
  Wire := Message.Compose();
  AssertEquals('Date: Wed, 9 Dec 2026 08:30:15 +0000' + LineEnd
    + 'From: "The shop" <shop@example.com>' + LineEnd
    + 'To: <ada@example.com>' + LineEnd
    + 'Cc: <bob@example.com>' + LineEnd
    + 'Reply-To: <help@example.com>' + LineEnd
    + 'Subject: Your order' + LineEnd
    + 'Message-ID: <one@example.com>' + LineEnd
    + 'MIME-Version: 1.0' + LineEnd
    + 'Content-Type: multipart/alternative; boundary="=_alt_here"' + LineEnd
    + LineEnd
    + '--=_alt_here' + LineEnd
    + 'Content-Type: text/plain; charset=utf-8' + LineEnd
    + 'Content-Transfer-Encoding: base64' + LineEnd
    + LineEnd
    + 'VGhhbmsgeW91Lg==' + LineEnd
    + '--=_alt_here' + LineEnd
    + 'Content-Type: text/html; charset=utf-8' + LineEnd
    + 'Content-Transfer-Encoding: base64' + LineEnd
    + LineEnd
    + 'PHA+VGhhbmsgeW91LjwvcD4=' + LineEnd
    + '--=_alt_here--' + LineEnd, Wire);
end;

procedure TMailMessageTests.TestHtmlAlone;
var
  Message: TMailMessage;
  Wire: string;
begin
  Message := NewMessage();
  Message.Text := '';
  Message.Html := '<p>Thank you.</p>';
  Wire := Message.Compose();
  AssertTrue(Pos('Content-Type: text/html; charset=utf-8' + LineEnd, Wire) >= 0);
  AssertTrue(Pos('multipart', Wire) < 0);
  AssertTrue(Pos('text/plain', Wire) < 0);
end;

procedure TMailMessageTests.TestAttachments;
var
  Message: TMailMessage;
  Wire, Long: string;
  Index: Int;
begin
  Message := NewMessage();
  Message.Html := '<p>Thank you.</p>';
  Long := '';
  for Index := 1 to 100 do
    Long := Long + 'x';
  Message.Attach('order.pdf', 'application/pdf', Long);
  Message.Attach('../../etc/pass"wd', 'not a type', 'abc');
  Message.Attach('', '', 'abc');
  AssertEquals(3, Message.AttachmentCount());
  Wire := Message.Compose();
  AssertTrue(Pos('Content-Type: multipart/mixed; boundary="=_mix_here"' + LineEnd + LineEnd
    + '--=_mix_here' + LineEnd
    + 'Content-Type: multipart/alternative; boundary="=_alt_here"' + LineEnd, Wire) >= 0);
  AssertTrue(Pos('--=_alt_here--' + LineEnd
    + '--=_mix_here' + LineEnd
    + 'Content-Type: application/pdf' + LineEnd
    + 'Content-Disposition: attachment;' + LineEnd
    + ' filename="order.pdf"' + LineEnd
    + 'Content-Transfer-Encoding: base64' + LineEnd
    + LineEnd
    + 'eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4' + LineEnd, Wire) >= 0);
  { no folder and no quote in a name, and a type that is one }
  AssertTrue(Pos('Content-Type: application/octet-stream' + LineEnd
    + 'Content-Disposition: attachment;' + LineEnd
    + ' filename=".._.._etc_pass_wd"' + LineEnd, Wire) >= 0);
  AssertTrue(Pos(' filename="attachment"' + LineEnd, Wire) >= 0);
  AssertTrue(Copy(Wire, Length(Wire) - 16, 16) = '--=_mix_here--' + LineEnd);
  { no line longer than 76 characters }
  Index := 0;
  while Index < Length(Wire) do
  begin
    AssertTrue(Pos(LineEnd, Copy(Wire, Index, 80)) >= 0);
    Index := Index + Pos(LineEnd, Copy(Wire, Index, 80)) + 2;
  end;
end;

procedure TMailMessageTests.TestWhatIsNotAscii;
var
  Message: TMailMessage;
  Wire: string;
begin
  Message := NewMessage();
  Message.Subject := 'Perché no';
  Message.FromName := 'Caffè "Roma"';
  Message.Text := 'Città';
  Message.Attach('società.pdf', 'application/pdf', 'abc');
  Wire := Message.Compose();
  AssertTrue(Pos('Subject: =?UTF-8?B?' + Base64Encode('Perché no') + '?=' + LineEnd, Wire) >= 0);
  AssertTrue(Pos('From: =?UTF-8?B?' + Base64Encode('Caffè "Roma"') + '?= <shop@example.com>' + LineEnd, Wire) >= 0);
  AssertTrue(Pos(LineEnd + Base64Encode('Città') + LineEnd, Wire) >= 0);
  { a name that is not ASCII: only the RFC 2231 form (with a plain one beside it some readers show that) }
  AssertTrue(Pos(' filename*=UTF-8''''societ%C3%A0.pdf' + LineEnd, Wire) >= 0);
  AssertEquals(-1, Pos('filename="', Wire));
  { an ASCII name with a quote in it }
  Message.FromName := 'The "best" shop\';
  AssertTrue(Pos('From: "The \"best\" shop\\" <shop@example.com>' + LineEnd, Message.Compose()) >= 0);
  { a long subject goes over several words, none cut inside a character }
  Message.Subject := 'èèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèèè';
  Wire := Message.Compose();
  AssertTrue(Pos('Subject: =?UTF-8?B?' + Base64Encode('èèèèèèèèèèèèèèèèèèèèè') + '?=' + LineEnd
    + ' =?UTF-8?B?' + Base64Encode('èèèèèèèèèèèèèèèèèèèèè') + '?=' + LineEnd
    + ' =?UTF-8?B?' + Base64Encode('èèèèèèèè') + '?=' + LineEnd, Wire) >= 0);
end;

procedure TMailMessageTests.TestTheRecipients;
var
  Message: TMailMessage;
  Everyone: TList<string>;
  Wire: string;
begin
  Message := NewMessage();
  Message.AddTo('bob@example.com');
  Message.AddCc('carol@example.com');
  Message.AddCc('ADA@example.com');
  Message.AddBcc('dave@example.com');
  Message.AddBcc('bob@example.com');
  Everyone := Message.Recipients();
  AssertEquals(4, Everyone.Count);
  AssertEquals('ada@example.com', Everyone[0]);
  AssertEquals('bob@example.com', Everyone[1]);
  AssertEquals('carol@example.com', Everyone[2]);
  AssertEquals('dave@example.com', Everyone[3]);
  Wire := Message.Compose();
  AssertTrue(Pos('To: <ada@example.com>,' + LineEnd + ' <bob@example.com>' + LineEnd
    + 'Cc: <carol@example.com>,' + LineEnd + ' <ADA@example.com>' + LineEnd, Wire) >= 0);
  { who is in Bcc is not written anywhere }
  AssertTrue(Pos('dave', Wire) < 0);
  AssertTrue(Pos('Bcc', Wire) < 0);
  { only hidden recipients: a message without To }
  Message := TMailMessage.Create();
  Message.From := 'shop@example.com';
  Message.AddBcc('dave@example.com');
  Message.Text := 'x';
  Wire := Message.Compose();
  AssertTrue(Pos('To:', Wire) < 0);
  AssertEquals(1, Message.Recipients().Count);
end;

procedure TMailMessageTests.TestAddressesThatCannotTravel;
begin
  AssertEquals('', FaultOfAddress('ada@example.com'));
  AssertEquals('', FaultOfAddress('o''brien+tag@example.co.uk'));
  AssertEquals('address', FaultOfAddress(''));
  AssertEquals('address', FaultOfAddress('ada'));
  AssertEquals('address', FaultOfAddress('@example.com'));
  AssertEquals('address', FaultOfAddress('ada@'));
  AssertEquals('address', FaultOfAddress('ada@b@example.com'));
  AssertEquals('address', FaultOfAddress('ada @example.com'));
  AssertEquals('address', FaultOfAddress('ada@example.com' + #13#10 + 'Bcc: x@example.com'));
  AssertEquals('address', FaultOfAddress('ada@example.com>' + #10 + 'RCPT TO:<x@example.com'));
  AssertEquals('address', FaultOfAddress('<ada@example.com>'));
  AssertEquals('address', FaultOfAddress('ada@example.com,bob@example.com'));
  AssertEquals('address', FaultOfAddress('"ada"@example.com'));
  AssertEquals('address', FaultOfAddress('adà@example.com'));
  AssertTrue(MailAddressOk('a@b'));
  AssertFalse(MailAddressOk('ada@example.com' + #0));
end;

procedure TMailMessageTests.TestAMessageThatCannotBeComposed;
var
  Message: TMailMessage;
begin
  AssertEquals('', FaultOfCheck(NewMessage()));
  Message := NewMessage();
  Message.From := 'shop';
  AssertEquals('address shop', FaultOfCheck(Message));
  Message := NewMessage();
  Message.ReplyTo := 'a b@example.com';
  AssertEquals('address a b@example.com', FaultOfCheck(Message));
  Message := NewMessage();
  Message.Subject := 'one' + #13#10 + 'Bcc: x@example.com';
  AssertEquals('message subject', FaultOfCheck(Message));
  Message := NewMessage();
  Message.FromName := 'one' + #10 + 'two';
  AssertEquals('message name', FaultOfCheck(Message));
  { no text at all is an empty text }
  Message := NewMessage();
  Message.Text := '';
  AssertEquals('', FaultOfCheck(Message));
  AssertTrue(Pos('Content-Transfer-Encoding: base64' + LineEnd + LineEnd, Message.Compose()) = Length(Message.Compose()) - 37);
  Message := TMailMessage.Create();
  Message.From := 'shop@example.com';
  Message.Text := 'x';
  AssertEquals('message recipients', FaultOfCheck(Message));
  { an empty subject is allowed }
  Message := NewMessage();
  Message.Subject := '';
  AssertEquals('', FaultOfCheck(Message));
end;

procedure TMailMessageTests.TestWhatComposeChoosesByItself;
var
  Message: TMailMessage;
  First, Second: string;
begin
  Message := NewMessage();
  Message.Moment := 0;
  Message.MessageId := '';
  Message.Boundary := '';
  Message.Html := '<p>x</p>';
  First := Message.Compose();
  Second := Message.Compose();
  AssertTrue(Pos('@example.com>' + LineEnd + 'MIME-Version', First) >= 0);
  AssertTrue(Pos('Date: ', First) = 0);
  { another identifier and another boundary each time }
  AssertTrue(First <> Second);
  AssertEquals(32, Length(MailRandomHex(16)));
  AssertTrue(MailRandomHex(16) <> MailRandomHex(16));
end;

initialization
  RegisterTest(TMailMessageTests);
end.
