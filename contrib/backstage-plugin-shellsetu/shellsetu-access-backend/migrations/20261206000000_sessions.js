/**
 * The access service's record of sessions.
 *
 * @param {import('knex').Knex} knex
 */
exports.up = async function up(knex) {
  await knex.schema.createTable('shellsetu_access_sessions', table => {
    table.comment('Sessions the ShellSetu relay recorded with the access service');
    table.string('session_id', 36).primary();
    table.string('email', 320).notNullable();
    table.string('user_ref', 255).notNullable().index();
    table.string('client_address', 45).notNullable();
    table.string('target_id', 128).notNullable().index();
    table.string('target_name', 255).notNullable();
    table.string('host', 253).notNullable();
    table.integer('port').notNullable();
    table.string('relay_instance', 128).notNullable();
    table.string('certificate_serial', 20).nullable();
    table.string('certificate_fingerprint', 50).nullable();
    table.boolean('certificate_verified').notNullable().defaultTo(false);
    table.string('client_kind', 16).nullable();
    table.string('state', 8).notNullable().index();
    table.string('started_at', 30).notNullable().index();
    table.string('last_seen_at', 30).notNullable();
    table.string('ended_at', 30).nullable();
    table.string('end_reason', 32).nullable();
    table.string('cut_at', 30).nullable();
    table.string('cut_reason', 32).nullable();
    table.bigInteger('bytes_to_server').nullable();
    table.bigInteger('bytes_to_browser').nullable();
  });
};

/**
 * @param {import('knex').Knex} knex
 */
exports.down = async function down(knex) {
  await knex.schema.dropTable('shellsetu_access_sessions');
};
