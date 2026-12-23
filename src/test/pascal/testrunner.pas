program TestRunner;

uses
  blaise.testing,
  blaise.testing.runner.text,
  mailkit.message.tests,
  mailkit.smtp.tests;

begin
  Halt(RunAll());
end.
