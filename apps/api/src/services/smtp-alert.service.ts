import net from 'node:net';
import { getEnv } from '../config/env.js';
import { logger } from '../config/logger.js';

function sendRawSmtpCommand(socket: net.Socket, command: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const onData = (chunk: Buffer) => {
      socket.off('error', onErr);
      resolve(chunk.toString('utf8'));
    };
    const onErr = (err: Error) => {
      socket.off('data', onData);
      reject(err);
    };
    socket.once('data', onData);
    socket.once('error', onErr);
    if (command) {
      socket.write(`${command}\r\n`);
    }
  });
}

export async function sendOperationalAlertEmail(input: {
  toEmail: string;
  subject: string;
  bodyText: string;
}): Promise<void> {
  if (process.env.NODE_ENV === 'test') {
    return;
  }
  const env = getEnv();
  const socket = net.createConnection({ host: env.SMTP_HOST, port: env.SMTP_PORT });
  socket.setTimeout(2500);
  try {
    await new Promise<void>((resolve, reject) => {
      socket.once('connect', () => resolve());
      socket.once('error', reject);
      socket.once('timeout', () => reject(new Error('SMTP connection timeout')));
    });

    await sendRawSmtpCommand(socket, '');
    await sendRawSmtpCommand(socket, 'EHLO prisma-vault.local');
    await sendRawSmtpCommand(socket, 'MAIL FROM:<security@vault.local>');
    await sendRawSmtpCommand(socket, `RCPT TO:<${input.toEmail.replace(/[\r\n<>]/g, '')}>`);
    await sendRawSmtpCommand(socket, 'DATA');
    await sendRawSmtpCommand(
      socket,
      [
        `From: ${env.SMTP_FROM}`,
        `To: <${input.toEmail.replace(/[\r\n<>]/g, '')}>`,
        `Subject: ${input.subject.replace(/[\r\n]/g, ' ')}`,
        'Content-Type: text/plain; charset=utf-8',
        '',
        input.bodyText,
        '.'
      ].join('\r\n')
    );
    await sendRawSmtpCommand(socket, 'QUIT');
  } catch (err) {
    logger.warn({ err, toEmail: input.toEmail }, 'Best-effort SMTP security alert failed');
  } finally {
    socket.destroy();
  }
}
