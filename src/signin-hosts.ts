// Decides which pages may receive a username or a password. A login page that
// moved to another site, or a recorded step that points to one, gets nothing.

/**
 * UGA's own sites and Duo's. No code or record in this repository proves the
 * exact names, so SIGN_IN_HOSTS can replace this list.
 */
export const DEFAULT_SIGN_IN_HOSTS: readonly string[] = ["uga.edu", "duosecurity.com"];

const HOST_NAME = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])$/;

/** Reads a comma-separated list. A typo stops the process instead of opening or closing a site. */
export function parseSignInHosts(text: string): readonly string[] {
  const hosts = text.toLowerCase().split(/[\s,]+/).filter((host) => host !== "");
  if (hosts.length === 0) return DEFAULT_SIGN_IN_HOSTS;
  const wrong = hosts.find((host) => !HOST_NAME.test(host));
  if (wrong !== undefined) {
    throw new Error(`SIGN_IN_HOSTS must be a list of host names such as sso.example.edu, not "${wrong}".`);
  }
  return hosts;
}

/** True for an https page on a listed host or on a real subdomain of one. */
export function isSignInPage(url: string, hosts: readonly string[]): boolean {
  if (!URL.canParse(url)) return false;
  const { protocol, hostname } = new URL(url);
  return protocol === "https:" && hosts.some((host) => hostname === host || hostname.endsWith(`.${host}`));
}

/**
 * The same check as page source, for scripts that receive their argument as `a`.
 * It runs in the same step as the fill, so a navigation cannot come in between.
 * A page can replace methods such as endsWith, so this uses only `location`,
 * which a page cannot replace, and plain comparisons.
 */
export const IN_PAGE_SIGN_IN_CHECK = `
  const onSignInPage = () => {
    if (location.protocol !== "https:") return false;
    const name = location.hostname;
    for (let i = 0; i < a.hosts.length; i += 1) {
      const host = a.hosts[i];
      const start = name.length - host.length;
      if (start < 0 || (start > 0 && name[start - 1] !== ".")) continue;
      let same = 0;
      while (same < host.length && name[start + same] === host[same]) same += 1;
      if (same === host.length) return true;
    }
    return false;
  };
`;
