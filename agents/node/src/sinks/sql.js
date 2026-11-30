'use strict';

const agent = require('../agent');
const hook = require('../hook');
const sql = require('../detection/sql');
const { analyzeSql } = require('./core');

function extractQueryText(firstArg) {
  if (typeof firstArg === 'string') return firstArg;
  if (firstArg && typeof firstArg === 'object') {
    if (typeof firstArg.text === 'string') return firstArg.text;
    if (typeof firstArg.sql === 'string') return firstArg.sql;
  }
  return '';
}

function wrapMethod(proto, methodName, sinkName, dialect) {
  if (!proto || typeof proto[methodName] !== 'function' || proto[methodName]._kovaWrapped) return;
  const orig = proto[methodName];
  function kovaSqlQuery(firstArg) {
    const text = extractQueryText(firstArg);
    if (text) {
      agent.guarded((ctx) => analyzeSql(ctx, text, sinkName, dialect));
    }
    return orig.apply(this, arguments);
  }
  kovaSqlQuery._kovaWrapped = true;
  proto[methodName] = kovaSqlQuery;
}

function patchPg(pg) {
  if (!pg) return pg;
  if (pg.Client && pg.Client.prototype) {
    wrapMethod(pg.Client.prototype, 'query', 'pg.Client.query', sql.POSTGRES);
  }
  if (pg.Pool && pg.Pool.prototype) {
    wrapMethod(pg.Pool.prototype, 'query', 'pg.Pool.query', sql.POSTGRES);
  }
  return pg;
}

function patchMysql(mod, label) {
  if (!mod) return mod;
  if (mod.Connection && mod.Connection.prototype) {
    wrapMethod(mod.Connection.prototype, 'query', `${label}.Connection.query`, sql.MYSQL);
    wrapMethod(mod.Connection.prototype, 'execute', `${label}.Connection.execute`, sql.MYSQL);
  }
  if (mod.Pool && mod.Pool.prototype) {
    wrapMethod(mod.Pool.prototype, 'query', `${label}.Pool.query`, sql.MYSQL);
    wrapMethod(mod.Pool.prototype, 'execute', `${label}.Pool.execute`, sql.MYSQL);
  }
  if (typeof mod.createConnection === 'function' && !mod.createConnection._kovaWrapped) {
    const orig = mod.createConnection;
    mod.createConnection = function kovaCreateConn() {
      const conn = orig.apply(this, arguments);
      if (conn && typeof conn.then === 'function') {
        return conn.then((c) => {
          if (c) {
            wrapMethod(Object.getPrototypeOf(c), 'query', `${label}.Connection.query`, sql.MYSQL);
            wrapMethod(Object.getPrototypeOf(c), 'execute', `${label}.Connection.execute`, sql.MYSQL);
          }
          return c;
        });
      }
      if (conn) {
        wrapMethod(Object.getPrototypeOf(conn), 'query', `${label}.Connection.query`, sql.MYSQL);
        wrapMethod(Object.getPrototypeOf(conn), 'execute', `${label}.Connection.execute`, sql.MYSQL);
      }
      return conn;
    };
    mod.createConnection._kovaWrapped = true;
  }
  return mod;
}

function patchSqlite3(sqlite3) {
  if (!sqlite3 || !sqlite3.Database || !sqlite3.Database.prototype) return sqlite3;
  const proto = sqlite3.Database.prototype;
  for (const m of ['all', 'get', 'run', 'exec', 'each', 'prepare']) {
    wrapMethod(proto, m, `sqlite3.Database.${m}`, sql.SQLITE);
  }
  return sqlite3;
}

function patchBetterSqlite3(Database) {
  if (typeof Database !== 'function' || !Database.prototype) return Database;
  wrapMethod(Database.prototype, 'prepare', 'better-sqlite3.Database.prepare', sql.SQLITE);
  wrapMethod(Database.prototype, 'exec', 'better-sqlite3.Database.exec', sql.SQLITE);
  return Database;
}

function patchMssql(mssql) {
  if (!mssql) return mssql;
  if (mssql.Request && mssql.Request.prototype) {
    wrapMethod(mssql.Request.prototype, 'query', 'mssql.Request.query', sql.SQLITE);
    wrapMethod(mssql.Request.prototype, 'batch', 'mssql.Request.batch', sql.SQLITE);
  }
  if (mssql.ConnectionPool && mssql.ConnectionPool.prototype) {
    wrapMethod(mssql.ConnectionPool.prototype, 'query', 'mssql.ConnectionPool.query', sql.SQLITE);
  }
  return mssql;
}

function patchSequelize(mod) {
  const Seq = (mod && mod.Sequelize) || mod;
  if (Seq && Seq.prototype) {
    wrapMethod(Seq.prototype, 'query', 'sequelize.Sequelize.query', sql.POSTGRES);
  }
  return mod;
}

function patchTypeorm(mod) {
  if (!mod) return mod;
  if (mod.DataSource && mod.DataSource.prototype) {
    wrapMethod(mod.DataSource.prototype, 'query', 'typeorm.DataSource.query', sql.POSTGRES);
  }
  if (mod.EntityManager && mod.EntityManager.prototype) {
    wrapMethod(mod.EntityManager.prototype, 'query', 'typeorm.EntityManager.query', sql.POSTGRES);
  }
  return mod;
}

function patchPrisma(mod) {
  if (!mod || !mod.PrismaClient || !mod.PrismaClient.prototype) return mod;
  wrapMethod(mod.PrismaClient.prototype, '$queryRawUnsafe', 'prisma.PrismaClient.$queryRawUnsafe', sql.POSTGRES);
  wrapMethod(mod.PrismaClient.prototype, '$executeRawUnsafe', 'prisma.PrismaClient.$executeRawUnsafe', sql.POSTGRES);
  return mod;
}

function install() {
  hook.registerModuleHook('pg', patchPg);
  hook.registerModuleHook('mysql2', (m) => patchMysql(m, 'mysql2'));
  hook.registerModuleHook('mysql2/promise', (m) => patchMysql(m, 'mysql2'));
  hook.registerModuleHook('sqlite3', patchSqlite3);
  hook.registerModuleHook('better-sqlite3', patchBetterSqlite3);
  hook.registerModuleHook('mssql', patchMssql);
  hook.registerModuleHook('sequelize', patchSequelize);
  hook.registerModuleHook('typeorm', patchTypeorm);
  hook.registerModuleHook('@prisma/client', patchPrisma);
}

module.exports = {
  install,
  patchPg,
  patchMysql,
  patchSqlite3,
  patchBetterSqlite3,
  patchMssql,
  patchSequelize,
  patchTypeorm,
  patchPrisma,
};
