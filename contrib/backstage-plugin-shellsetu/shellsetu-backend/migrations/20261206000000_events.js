/**
 * ShellSetu's session events, as received, and the sessions put together from them.
 *
 * @param {import('knex').Knex} knex
 */
exports.up = async function up(knex) {
  await knex.schema.createTable('shellsetu_events', table => {
    table.comment('Events received from the ShellSetu relay webhook, one row per event id');
    table.string('id', 32).primary();
    table.string('type', 64).notNullable();
    table.string('time', 40).notNullable();
    table.string('session_id', 64).nullable().index();
    table.string('certificate_serial', 20).nullable().index();
    table.string('user', 320).nullable().index();
    table.text('payload').notNullable();
    table.string('received_at', 40).notNullable();
    table.index(['type', 'time']);
  });
  await knex.schema.createTable('shellsetu_sessions', table => {
    table.comment('One row per session, from its session.opened and session.closed events');
    table.string('session_id', 64).primary();
    table.text('opened').nullable();
    table.text('closed').nullable();
    table.string('state', 8).notNullable();
    table.string('start', 40).nullable().index();
    table.string('user', 320).nullable().index();
    table.string('certificate_serial', 20).nullable().index();
  });
};

/**
 * @param {import('knex').Knex} knex
 */
exports.down = async function down(knex) {
  await knex.schema.dropTable('shellsetu_sessions');
  await knex.schema.dropTable('shellsetu_events');
};
