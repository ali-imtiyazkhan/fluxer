/*
 * Copyright (C) 2026 Fluxer Contributors
 *
 * This file is part of Fluxer.
 *
 * Fluxer is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Fluxer is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with Fluxer. If not, see <https://www.gnu.org/licenses/>.
 */

import {
	clearTestEmails,
	createAuthHarness,
	createTestAccount,
	createTotpSecret,
	findLastTestEmail,
	listTestEmails,
	type TestAccount,
	totpCodeNow,
} from '@fluxer/api/src/auth/tests/AuthTestUtils';
import type {ApiTestHarness} from '@fluxer/api/src/test/ApiTestHarness';
import {createBuilder, createBuilderWithoutAuth} from '@fluxer/api/src/test/TestRequestBuilder';
import {afterAll, beforeAll, beforeEach, describe, expect, it} from 'vitest';

interface EmailChangeStartResponse {
	ticket: string;
	require_original: boolean;
}

interface EmailChangeVerifyOriginalResponse {
	original_proof: string;
}

interface EmailChangeRequestNewResponse {
	ticket: string;
	new_email: string;
}

interface EmailChangeVerifyNewResponse {
	email_token: string;
}

interface BackupCodesResponse {
	backup_codes: Array<{code: string; consumed: boolean}>;
}

async function loginWithTotp(harness: ApiTestHarness, account: TestAccount, secret: string): Promise<TestAccount> {
	const loginResp = await createBuilderWithoutAuth<{mfa: true; ticket: string} | {mfa: false; token: string}>(harness)
		.post('/auth/login')
		.body({
			email: account.email,
			password: account.password,
		})
		.execute();

	if (!loginResp.mfa) {
		throw new Error('Expected MFA login');
	}

	const mfaLoginResp = await createBuilderWithoutAuth<{token: string}>(harness)
		.post('/auth/login/mfa/totp')
		.body({
			ticket: loginResp.ticket,
			code: totpCodeNow(secret),
		})
		.execute();

	return {...account, token: mfaLoginResp.token};
}

describe('Email change with MFA contest', () => {
	let harness: ApiTestHarness;

	beforeAll(async () => {
		harness = await createAuthHarness();
	});

	beforeEach(async () => {
		await harness.reset();
		await clearTestEmails(harness);
	});

	afterAll(async () => {
		await harness?.shutdown();
	});

	it('successfully changes email when MFA is enabled using mfa_code in final patch', async () => {
		const account = await createTestAccount(harness);
		const secret = createTotpSecret();
		
		// Enable MFA
		await createBuilder<BackupCodesResponse>(harness, account.token)
			.post('/users/@me/mfa/totp/enable')
			.body({
				secret,
				code: totpCodeNow(secret),
				password: account.password,
			})
			.execute();

		// Relogin with MFA to get a fresh token
		const mfaAccount = await loginWithTotp(harness, account, secret);

		// Start email change
		const startResp = await createBuilder<EmailChangeStartResponse>(harness, mfaAccount.token)
			.post('/users/@me/email-change/start')
			.body({mfa_method: 'totp', mfa_code: totpCodeNow(secret)})
			.execute();

		const emails = await listTestEmails(harness, {recipient: account.email});
		const originalEmail = findLastTestEmail(emails, 'email_change_original');
		const originalCode = originalEmail!.metadata!.code!;

		const verifyOriginalResp = await createBuilder<EmailChangeVerifyOriginalResponse>(harness, mfaAccount.token)
			.post('/users/@me/email-change/verify-original')
			.body({
				ticket: startResp.ticket,
				code: originalCode,
				mfa_method: 'totp',
				mfa_code: totpCodeNow(secret)
			})
			.execute();

		const newEmail = `mfa-test-new-${Date.now()}@example.com`;
		const requestNewResp = await createBuilder<EmailChangeRequestNewResponse>(harness, mfaAccount.token)
			.post('/users/@me/email-change/request-new')
			.body({
				ticket: startResp.ticket,
				new_email: newEmail,
				original_proof: verifyOriginalResp.original_proof,
				mfa_method: 'totp',
				mfa_code: totpCodeNow(secret)
			})
			.execute();

		const newEmails = await listTestEmails(harness, {recipient: newEmail});
		const newEmailData = findLastTestEmail(newEmails, 'email_change_new');
		const newCode = newEmailData!.metadata!.code!;

		const verifyNewResp = await createBuilder<EmailChangeVerifyNewResponse>(harness, mfaAccount.token)
			.post('/users/@me/email-change/verify-new')
			.body({
				ticket: startResp.ticket,
				code: newCode,
				original_proof: verifyOriginalResp.original_proof,
				mfa_method: 'totp',
				mfa_code: totpCodeNow(secret)
			})
			.execute();

		// Final PATCH to complete email change
		await createBuilder(harness, mfaAccount.token)
			.patch('/users/@me')
			.body({
				email_token: verifyNewResp.email_token,
				mfa_method: 'totp',
				mfa_code: totpCodeNow(secret)
			})
			.expect(200)
			.execute();

		// Verify email was changed
		const me = await createBuilder<any>(harness, mfaAccount.token).get('/users/@me').execute();
		expect(me.email).toBe(newEmail);
	});
});
