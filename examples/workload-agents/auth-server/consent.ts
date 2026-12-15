import type { ConsentDescription } from '@cloudflare/workers-oauth-provider';

/**
 * The page `/authorize` shows before a client gets anything: who is asking, where access will be
 * sent, and what for. See docs/consent-page.md for what such a page must show and why.
 *
 * A client's name, URLs and scopes come from its registration or its metadata document, so whoever
 * registered it chose them. Every value is escaped: unescaped, they would be script running on the
 * authorization server's origin.
 */

const escape = (value: string) => value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

export function consentPage(details: ConsentDescription, handle: string, signedInAs: string): string {
  const name = escape(details.clientName);
  const origin = details.clientDomain
    ? `Published by <strong>${escape(details.clientDomain)}</strong>.`
    : 'This app registered itself; its name is not verified.';
  const scopes = details.scope
    .map(
      (scope) => `<label><input type="checkbox" name="scope" value="${escape(scope)}" checked> ${escape(scope)}</label>`
    )
    .join('<br>');
  return `<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize ${name}</title>
<h1>Allow ${name} to act for you?</h1>
<p>You are signed in as <strong>${escape(signedInAs)}</strong>.</p>
<p>${origin} Access will be sent to <strong>${escape(details.redirectHost)}</strong>.</p>
${details.redirectIsLoopback ? '<p><strong>This sends access to an app on your computer.</strong> Continue only if you just started signing in from it.</p>' : ''}
<form method="post">
  <input type="hidden" name="handle" value="${escape(handle)}">
  ${scopes}
  <p><button name="decision" value="approve">Allow</button> <button name="decision" value="deny">Deny</button></p>
</form>`;
}
