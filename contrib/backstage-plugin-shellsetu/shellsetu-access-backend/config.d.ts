export interface Config {
  shellsetuAccess?: {
    /**
     * The static token the ShellSetu relay sends (its ACCESS_API_TOKEN), at least 32 characters. Unset or shorter:
     * every relay request is answered 503 and the relay allows nothing.
     * @visibility secret
     */
    relayToken?: string;
    /**
     * Which catalog entities may take part in access decisions. Required: without locations for both, every relay
     * request is answered 503. An entity is trusted when its `backstage.io/managed-by-origin-location` is one of
     * `locations`, its `backstage.io/managed-by-location` is one of `locations` or `subLocations`, and, when
     * `namespaces` are given, its namespace is one of them. Namespaces only narrow: they are chosen by the author.
     */
    trust?: {
      /** Where ssh-server Resources may come from. */
      servers?: { locations?: string[]; subLocations?: string[]; namespaces?: string[] };
      /** Where Users and Groups may come from. */
      people?: {
        locations?: string[];
        subLocations?: string[];
        namespaces?: string[];
        /**
         * Whose word makes someone a member: `group` (default) believes only the trusted Group's `spec.members`;
         * `either` also believes a trusted User's `spec.memberOf`.
         */
        membershipFrom?: 'group' | 'either';
      };
    };
    /**
     * The hosts a server may point at: CIDRs written in full, single addresses, host names, and `*.example.com` for
     * subdomains. A server whose `shellsetu.io/host` is outside them is ignored. Unset: any host.
     */
    allowedHosts?: string[];
    /**
     * Let people open a server on a port of their choosing (API 1.6.0). Default false: any port other than the
     * server's own is refused (403 NOT_REACHABLE).
     */
    allowChosenPorts?: boolean;
    /**
     * Who may read everyone's sessions in the read routes. `users` are user entity references matched against the
     * signed-in user (`ada` is `user:default/ada`); `groups` are group entity references, and a reader is in one only
     * by the access rule (a trusted user listed by the trusted group, or either side with membershipFrom "either"),
     * never by the sign-in token's ownership references. An entry that is not a reference of that kind is dropped
     * with a warning and grants nothing; an empty entry refuses every relay request (503). Without readAll everyone
     * sees only their own sessions. With the permission framework on, a reader also needs
     * `shellsetu.access.sessions.read`.
     */
    readAll?: { users?: string[]; groups?: string[] };
  };
}
