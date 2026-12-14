import { createHash, timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import ipaddr from 'ipaddr.js';
import { createTransport } from 'nodemailer';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

const address = z.email().max(254).regex(/^[^\s,;<>]+$/);
const line = z.string().min(1).regex(/^[^\u0000-\u001f\u007f]+$/);
const account = z.strictObject({
  tenantId: z.uuid(),
  host: z.hostname().max(253).refine(h => h.includes('.') && !h.endsWith('.')),
  port: z.int().refine(n => [25, 465, 587, 2525].includes(n)),
  tls: z.enum(['tls', 'starttls']),
  login: line.max(320), password: line.max(1024), from: address,
});
export const message = z.strictObject({
  to: address.describe('Один адрес электронной почты без имени и списка рассылки.'),
  subject: line.max(998).refine(s => !!s.trim()),
  body: z.string().min(1).max(500000).refine(s => !!s.trim() && !s.includes('\0')),
});

// Same all-answers policy as BiNetwork browser resolvePublicHost. Dial the
// validated IP, preserving the original hostname only for TLS verification.
export async function transportOptions(connection, resolve = lookup) {
  const c = account.parse(connection);
  const rows = await resolve(c.host, { all: true, verbatim: true });
  if (!rows.length || rows.some(({ address }) => ipaddr.process(address).range() !== 'unicast'))
    throw new Error('address_denied');
  const ip = rows.find(row => row.family === 4) ?? rows[0];
  return {
    host: ip.address, port: c.port, secure: c.tls === 'tls', requireTLS: c.tls === 'starttls',
    tls: { servername: c.host, rejectUnauthorized: true, minVersion: 'TLSv1.2' },
    auth: { user: c.login, pass: c.password },
    connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 20000,
    disableFileAccess: true, disableUrlAccess: true,
  };
}

const result = (data, error = false) => ({
  content: [{ type: 'text', text: JSON.stringify(data) }],
  structuredContent: data, isError: error,
});
export async function send(connection, input, open) {
  const { to, subject, body } = message.parse(input);
  let smtp;
  try {
    smtp = await open(connection);
    const info = await smtp.sendMail({
      from: connection.from, to, subject, text: body,
      envelope: { from: connection.from, to: [to] },
    });
    if (info.accepted?.length === 1 && info.accepted[0].toLowerCase() === to.toLowerCase() &&
        /^250\b/.test(info.response)) {
      return result({ status: 'accepted', from: connection.from, to, messageId: info.messageId });
    }
  } catch (e) {
    // No raw SMTP responses in MCP output: servers can echo credentials.
    if (!smtp || e.code === 'EAUTH' || e.code === 'EENVELOPE' ||
        (e.responseCode >= 400 && e.responseCode < 600)) {
      return result({ status: 'not_dispatched', reason: !smtp ? 'SMTP недоступен или адрес запрещён.'
        : e.code === 'EAUTH' ? 'Проверьте учётные данные SMTP.' : 'Сервер отклонил письмо.' }, true);
    }
  } finally {
    smtp?.close();
  }
  return result({ status: 'unknown', reason: 'Нет подтверждения от SMTP. Проверьте отправку перед повтором.' }, true);
}

function skill(connection, open) {
  const server = new McpServer({ name: 'email-mcp', version: '1.0.0' });
  server.registerTool('send_email', {
    title: 'Отправить письмо',
    description: 'Отправляет одно реальное письмо обычным текстом с почты подключённого клуба. accepted означает приём SMTP-сервером. Доставка во входящие и прочтение не подтверждены.',
    inputSchema: message,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  }, args => send(connection, args, open));
  return server;
}

const digest = value => createHash('sha256').update(value).digest();
export function emailServer({ token, reservedFrom, reservedTenant }, open = async c => createTransport(await transportOptions(c))) {
  if (!token || token.length < 32 || !!reservedFrom !== !!reservedTenant)
    throw new Error('invalid_configuration');
  if (reservedFrom) { address.parse(reservedFrom); z.uuid().parse(reservedTenant); }
  return createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (req.headers.origin || !timingSafeEqual(digest(req.headers.authorization ?? ''), digest('Bearer ' + token)))
      return res.writeHead(401).end();
    if (req.url === '/health' && req.method === 'GET') return res.writeHead(200).end('ok');
    if (req.url !== '/mcp' && req.url !== '/verify') return res.writeHead(404).end();
    if (req.method !== 'POST') return res.writeHead(405, { Allow: 'POST' }).end();
    let connection;
    try {
      connection = account.parse(JSON.parse(Buffer.from(req.headers['x-bn-smtp'], 'base64url').toString()));
    } catch { return res.writeHead(400).end(); }
    if (reservedFrom && connection.from.toLowerCase() === reservedFrom.toLowerCase() &&
        connection.tenantId !== reservedTenant) return res.writeHead(403).end();
    if (req.url === '/verify') {
      let smtp;
      try {
        smtp = await open(connection);
        await smtp.verify();
        return res.writeHead(204).end();
      } catch (e) {
        return res.writeHead(e.code === 'EAUTH' ? 422 : 400).end();
      } finally { smtp?.close(); }
    }
    const server = skill(connection, open);
    res.on('close', () => void server.close().catch(() => {}));
    try {
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      await server.connect(transport);
      await transport.handleRequest(req, res);
    } catch {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  emailServer({ token: process.env.BN_EMAIL_TOKEN, reservedFrom: process.env.RESERVED_FROM,
    reservedTenant: process.env.RESERVED_TENANT_ID }).listen(Number(process.env.PORT ?? 8070), '0.0.0.0');
}
