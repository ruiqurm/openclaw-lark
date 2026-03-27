/**
 * Copyright (c) 2026 ByteDance Ltd. and/or its affiliates
 * SPDX-License-Identifier: MIT
 *
 * feishu_auth command — 飞书用户权限批量授权命令实现
 *
 * 任何用户均可使用此命令为自己授权缺失的 user scopes。
 * 直接调用 executeAuthorize() 发起 OAuth Device Flow，支持分批授权。
 */

import type { OpenClawConfig } from 'openclaw/plugin-sdk';
import type { ConfiguredLarkAccount } from '../core/types';
import { executeAuthorize } from '../tools/oauth';
import { getTicket } from '../core/lark-ticket';
import type { LarkTicket } from '../core/lark-ticket';
import { getLarkAccount } from '../core/accounts';
import { LarkClient } from '../core/lark-client';
import { getAppGrantedScopes, getAppInfo } from '../core/app-scope-checker';
import { getStoredToken, tokenStatus } from '../core/token-store';
import { filterSensitiveScopes } from '../core/tool-scopes';
import { openPlatformDomain } from '../core/domains';
import { larkLogger } from '../core/lark-logger';

import type { FeishuLocale } from './locale';

const log = larkLogger('commands/auth');

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const MAX_SCOPES_PER_BATCH = 100;

// ---------------------------------------------------------------------------
// I18n text map
// ---------------------------------------------------------------------------

const T: Record<
  FeishuLocale,
  {
    noIdentity: string;
    accountIncomplete: (accountId: string) => string;
    missingSelfManage: (link: string) => string;
    missingOfflineAccess: (link: string) => string;
    noUserScopes: string;
    allAuthorized: (count: number) => string;
    authSent: string;
    authRequestFailed: (msg: string) => string;
  }
> = {
  zh_cn: {
    noIdentity: '❌ 无法获取用户身份，请在飞书对话中使用此命令',
    accountIncomplete: (accountId) => `❌ 账号 ${accountId} 配置不完整`,
    missingSelfManage: (link) =>
      `❌ 应用缺少核心权限 application:application:self_manage，无法查询可授权 scope 列表。\n\n请管理员在飞书开放平台开通此权限后重试：[申请权限](${link})`,
    missingOfflineAccess: (link) =>
      `❌ 应用缺少核心权限 offline_access，无法查询可授权 scope 列表。\n\n请管理员在飞书开放平台开通此权限后重试：[申请权限](${link})`,
    noUserScopes: '当前应用未开通任何用户级权限，无需授权。',
    allAuthorized: (count) => `✅ 您已授权所有可用权限（共 ${count} 个），无需重复授权。`,
    authSent: '✅ 已发送授权请求',
    authRequestFailed: (msg) => `❌ 授权请求失败：${msg}`,
  },
  en_us: {
    noIdentity: '❌ Unable to identify user. Please use this command in a Feishu conversation.',
    accountIncomplete: (accountId) => `❌ Account ${accountId} configuration is incomplete`,
    missingSelfManage: (link) =>
      `❌ App is missing the core permission application:application:self_manage and cannot query available scopes.\n\nPlease ask an admin to grant this permission on the Feishu Open Platform: [Apply](${link})`,
    missingOfflineAccess: (link) =>
      `❌ App is missing the core permission offline_access and cannot query available scopes.\n\nPlease ask an admin to grant this permission on the Feishu Open Platform: [Apply](${link})`,
    noUserScopes: 'No user-level permissions are enabled for this app. Authorization is not needed.',
    allAuthorized: (count) =>
      `✅ You have authorized all available permissions (${count} total). No re-authorization needed.`,
    authSent: '✅ Authorization request sent',
    authRequestFailed: (msg) => `❌ Authorization request failed: ${msg}`,
  },
};

// ---------------------------------------------------------------------------
// Auth result types (separate side-effects from text generation)
// ---------------------------------------------------------------------------

type AuthResult =
  | { kind: 'no_identity' }
  | { kind: 'account_incomplete'; accountId: string }
  | { kind: 'missing_self_manage'; link: string }
  | { kind: 'missing_offline_access'; link: string }
  | { kind: 'no_user_scopes' }
  | { kind: 'all_authorized'; count: number }
  | { kind: 'auth_sent' }
  | { kind: 'auth_request_failed'; message: string };

/**
 * Format an AuthResult into a locale-specific message string.
 */
function formatAuthResult(result: AuthResult, locale: FeishuLocale): string {
  const t = T[locale];
  switch (result.kind) {
    case 'no_identity':
      return t.noIdentity;
    case 'account_incomplete':
      return t.accountIncomplete(result.accountId);
    case 'missing_self_manage':
      return t.missingSelfManage(result.link);
    case 'missing_offline_access':
      return t.missingOfflineAccess(result.link);
    case 'no_user_scopes':
      return t.noUserScopes;
    case 'all_authorized':
      return t.allAuthorized(result.count);
    case 'auth_sent':
      return t.authSent;
    case 'auth_request_failed':
      return t.authRequestFailed(result.message);
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * 从 executeAuthorize() 返回值中提取失败信息。
 * 返回 undefined 表示未检测到失败。
 */
function extractAuthorizeFailureMessage(
  result: { content: Array<{ type: 'text'; text: string }>; details: unknown },
): string | undefined {
  const details = result.details as Record<string, unknown> | undefined;
  if (!details) return undefined;
  if (details.error) return String(details.message ?? details.error);
  if (details.success === false) return String(details.message ?? 'unknown error');
  return undefined;
}

/**
 * 将缺失的 scope 分批发起 OAuth Device Flow 授权请求。
 * 使用链式回调（onAuthComplete）在每批完成后自动触发下一批。
 */
async function sendMissingScopesAuthorizeRequests(params: {
  config: OpenClawConfig;
  account: ConfiguredLarkAccount;
  senderOpenId: string;
  missingScopes: string[];
  totalScopes: number;
  ticket: LarkTicket;
}): Promise<AuthResult> {
  const { config, account, senderOpenId, missingScopes, totalScopes, ticket } = params;

  const batches: string[][] = [];
  for (let i = 0; i < missingScopes.length; i += MAX_SCOPES_PER_BATCH) {
    batches.push(missingScopes.slice(i, i + MAX_SCOPES_PER_BATCH));
  }

  log.info(`${missingScopes.length} missing scopes, ${batches.length} batch(es)`);

  const startBatch = async (batchIndex: number): Promise<void> => {
    if (batchIndex >= batches.length) {
      log.info('all batches completed');
      return;
    }

    const batch = batches[batchIndex];
    const scope = batch.join(' ');

    let batchInfo = '';
    if (batches.length > 1) {
      batchInfo =
        `\n\n📋 授权进度：第 ${batchIndex + 1}/${batches.length} 批` +
        `（本批 ${batch.length} 个权限，共 ${totalScopes} 个）`;
      if (batchIndex < batches.length - 1) {
        batchInfo += `\n授权完成后将自动发起下一批。`;
      } else {
        batchInfo += `\n这是最后一批，授权完成后即可使用所有功能。`;
      }
    }

    const batchTicket: LarkTicket = {
      ...ticket,
      messageId: `auth-cmd:${Date.now()}`,
      chatId: senderOpenId,
    };

    log.info(`starting batch ${batchIndex + 1}/${batches.length}, scopes=${batch.length}`);

    const result = await executeAuthorize({
      account,
      senderOpenId,
      scope,
      isBatchAuth: true,
      totalAppScopes: totalScopes,
      alreadyGranted: batchIndex * MAX_SCOPES_PER_BATCH,
      batchInfo,
      skipSyntheticMessage: true,
      cfg: config,
      ticket: batchTicket,
      onAuthComplete: async () => {
        log.info(`batch ${batchIndex + 1}/${batches.length} auth completed`);
        await startBatch(batchIndex + 1);
      },
    });

    const failMsg = extractAuthorizeFailureMessage(result);
    if (failMsg) {
      throw new Error(failMsg);
    }
  };

  try {
    await startBatch(0);
    return { kind: 'auth_sent' };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    log.error(`auth request failed: ${message}`);
    return { kind: 'auth_request_failed', message };
  }
}

// ---------------------------------------------------------------------------
// Core logic (executes side-effects exactly once)
// ---------------------------------------------------------------------------

/**
 * Execute the auth command logic, including side-effects (executeAuthorize).
 * Returns a discriminated result that can be formatted into any locale.
 */
async function executeFeishuAuth(config: OpenClawConfig): Promise<AuthResult> {
  const ticket = getTicket();
  const senderOpenId = ticket?.senderOpenId;

  if (!senderOpenId) {
    return { kind: 'no_identity' };
  }

  const acct = getLarkAccount(config, ticket.accountId);
  if (!acct.configured) {
    return { kind: 'account_incomplete', accountId: ticket.accountId };
  }

  const sdk = LarkClient.fromAccount(acct).sdk;
  const { appId } = acct;

  const openDomain = openPlatformDomain(acct.brand);

  try {
    await getAppInfo(sdk, appId);
  } catch {
    const link = `${openDomain}/app/${appId}/auth?q=application:application:self_manage&op_from=feishu-openclaw&token_type=tenant`;
    return { kind: 'missing_self_manage', link };
  }

  // 预检：是否还有未授权的 scope
  let appScopes: string[];
  try {
    appScopes = await getAppGrantedScopes(sdk, appId, 'user');
  } catch {
    const link = `${openDomain}/app/${appId}/auth?q=application:application:self_manage&op_from=feishu-openclaw&token_type=tenant`;
    return { kind: 'missing_self_manage', link };
  }

  // offline_access 预检 — OAuth 必须的前提权限
  const allScopes = await getAppGrantedScopes(sdk, appId);
  if (allScopes.length > 0 && !allScopes.includes('offline_access')) {
    const link = `${openDomain}/app/${appId}/auth?q=offline_access&op_from=feishu-openclaw&token_type=user`;
    return { kind: 'missing_offline_access', link };
  }

  appScopes = filterSensitiveScopes(appScopes);

  if (appScopes.length === 0) {
    return { kind: 'no_user_scopes' };
  }

  const existing = await getStoredToken(appId, senderOpenId);
  const tokenValid = existing && tokenStatus(existing) !== 'expired';
  const grantedScopes = new Set(tokenValid ? (existing.scope?.split(/\s+/).filter(Boolean) ?? []) : []);
  const missingScopes = appScopes.filter((s) => !grantedScopes.has(s));

  if (missingScopes.length === 0) {
    return { kind: 'all_authorized', count: appScopes.length };
  }

  // 为当前用户发起批量授权（支持分批）
  return sendMissingScopesAuthorizeRequests({
    config,
    account: acct,
    senderOpenId,
    missingScopes,
    totalScopes: appScopes.length,
    ticket,
  });
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * 执行飞书用户权限批量授权命令
 * 任何用户均可使用，为自己授权缺失的 user scopes
 */
export async function runFeishuAuth(config: OpenClawConfig, locale: FeishuLocale = 'zh_cn'): Promise<string> {
  const result = await executeFeishuAuth(config);
  return formatAuthResult(result, locale);
}

/**
 * 运行飞书授权命令，同时生成中英双语结果。
 * 副作用（executeAuthorize）只执行一次，结果格式化为双语文本。
 */
export async function runFeishuAuthI18n(config: OpenClawConfig): Promise<Record<FeishuLocale, string>> {
  const result = await executeFeishuAuth(config);
  return {
    zh_cn: formatAuthResult(result, 'zh_cn'),
    en_us: formatAuthResult(result, 'en_us'),
  };
}
