# mailkit

Sending mail from a [Blaise](https://github.com/graemeg/blaise) program: composing a message and
handing it to an SMTP server, in clear or over TLS, signing in when the server asks for it.
No dependencies beyond the library of Blaise. MIT.

    Client := TSmtpClient.Create();
    Client.Configure('smtps://shop%40example.com@mail.example.com');
    Client.Password := Secret;

    Message := TMailMessage.Create();
    Message.From := 'shop@example.com';
    Message.FromName := 'The shop';
    Message.AddTo('ada@example.com');
    Message.Subject := 'Your order';
    Message.Text := 'Thank you.';
    Message.Html := '<p>Thank you.</p>';
    Message.Attach('order.pdf', 'application/pdf', Bytes);

    Client.Send(Message);

## The units

- `mailkit.message`: `TMailMessage`. Sender with a name, To, Cc, Bcc, Reply-To, subject, a text,
  an HTML page, attachments; `Compose` gives the text as it travels (RFC 5322, MIME). A text
  alone is `text/plain`; text and HTML are `multipart/alternative`; attachments make it
  `multipart/mixed`. Everything travels in base64; what is not ASCII in a header goes in encoded
  words (RFC 2047), in the name of a file also as RFC 2231.
- `mailkit.smtp`: `TSmtpClient`. One message, one connection. `Send` raises, `TrySend` answers.
- `mailkit.connection`: the connection, with its limits on every wait, and the TLS.
- `mailkit.core`: `EMail`, the error.

## Reaching the server

| Address | Port if not said | What happens |
|---|---|---|
| `smtp://host` | 25 | in clear: for the relay of the machine or of the inner network |
| `smtp+starttls://host` | 587 | starts in clear, then TLS (STARTTLS) |
| `smtps://host` | 465 | TLS from the first byte |

A user goes before the host (`smtps://user@host`, with `%40` for an `@` in it); the password
can follow it (`user:password@`) or, better, be given apart (`Client.Password`), so that it is
not in a command line or in a file that others read.

What is decided here, and cannot be turned off:

- **The certificate of the server is always verified**, against the certificates of the system
  and those of `CaFile` (a PEM file, for a server with an authority of your own), for the name
  of the host (or `TlsName`).
- **STARTTLS is never optional.** With `smtp+starttls://`, a server that does not offer it is an
  error: whoever sits in the middle could take the offer away. Text that arrives in clear right
  behind the reply to STARTTLS is an error too.
- **A password is never sent without TLS.** With `smtp://` and a user, `Send` fails before
  connecting.
- **The recipients are all or none.** If the server refuses one, the message is not sent.

Signing in is `AUTH PLAIN` or `AUTH LOGIN`, whichever the server offers. Not here: `CRAM-MD5`,
OAuth (`XOAUTH2`), a certificate of the client. Without OAuth: Gmail takes an "app password";
**Microsoft 365 is retiring user and password for sending** (off by default for existing tenants
from the end of December 2026, removal to be dated in 2027, then `550 5.7.30`): check its state
before counting on it, or send through a delivery service.

Which TLS: a provider installed by the program (`GTlsProvider`) if there is one; otherwise
OpenSSL 3 when the machine has it (`libssl.so.3`: TLS 1.2 and 1.3), and when it has not, the TLS
of Blaise, which needs no library and speaks TLS 1.3 only. `MailTlsInUse` says which.

## Errors

Every failure is an `EMail`: `Fault` with a name that does not change (`MailFaultName`), so a
program can write the text in its own language; `Code`, the reply of the server when there is
one; `Detail`, what the server or the TLS said, for a log.

`address` `message` `config` `insecure` `resolve` `connect` `timeout` `tls` `starttls`
`protocol` `greeting` `auth.unsupported` `auth.refused` `sender` `recipient` `size` `data`

## Against the injection of headers

An address is accepted only if it is plain: `something@something` in printable ASCII, without
spaces and without `< > ( ) [ ] , ; : \ "`. A subject or a name with a control character is
refused. The name of an attached file loses folders, quotes and control characters. Whether an
address exists, or is written the way people write them, is not decided here (see
[validator](https://github.com/francescotinti/validator)).

## Limits to know

- Addresses with letters that are not ASCII (SMTPUTF8) are refused.
- No queue and no second attempt: a message that does not go is an error, and the program decides.
- No pipelining, no connection kept between two messages.
- Each wait has a limit (`ConnectTimeoutMs`, `IoTimeoutMs`, five seconds each); looking up the
  name of the host has not. For that long whoever calls `Send` waits. In clear the thread
  waits; over TLS, inside a fiber of Blaise, the fiber is parked.
- Not tried: a server on the Internet; a server that stops at TLS 1.2 on a machine without OpenSSL.

## Building and testing

    ./build.sh          # PasBuild "test": expected "OK (28 tests)"

`PASBUILD` and `BLAISE` say where the two programs are. Blaise v0.18.0-SNAPSHOT is needed (its main
branch at commit `742b5a5`, 2026-12-30, or later): the connection calls two routines of Blaise's
runtime that were renamed after v0.17.0 (`_WouldBlock`, `_Interrupted`), and with an older compiler
the program does not start ("undefined symbol"). The tests start an SMTP server of their
own inside the test program (`mailkit.fakeserver`), with the certificate of `src/test/tls`: made
for the tests, its key is public on purpose.
