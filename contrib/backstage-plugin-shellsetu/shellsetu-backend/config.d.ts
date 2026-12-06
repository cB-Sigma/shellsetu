export interface Config {
  shellsetu?: {
    /**
     * The relay's EVENTS_WEBHOOK_SECRET, at least 32 characters: every event's signature is checked with it. Unset
     * or shorter: every event is answered 503.
     * @visibility secret
     */
    webhookSecret?: string;
    /**
     * Who may read everyone's sessions and certificates: user entity references (`ada` is `user:default/ada`).
     * Without it everyone sees only their own. With the permission framework on, they also need
     * `shellsetu.sessions.read`. Groups are not supported here.
     */
    readAll?: { users?: string[] };
  };
}
