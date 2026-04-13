<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2022 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Mail\Integration;

use OCA\Mail\Account;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\Http\Client\IClientService;
use OCP\IConfig;
use OCP\IURLGenerator;
use OCP\Security\ICrypto;
use Psr\Log\LoggerInterface;
use function json_encode;

class GoogleIntegration extends AbstractOpenIdIntegration {
	public function getProviderKey(): string {
		return 'google';
	}

	public function __construct(ITimeFactory $timeFactory,
		IConfig $config,
		ICrypto $crypto,
		IClientService $clientService,
		IURLGenerator $urlGenerator,
		LoggerInterface $logger) {
		parent::__construct($timeFactory, $config, $crypto, $clientService, $urlGenerator, $logger);
	}

	protected function matchesOpenIdAccount(Account $account): bool {
		return $account->getMailAccount()->getInboundHost() === 'imap.gmail.com'
			&& $account->getMailAccount()->getAuthMethod() === 'xoauth2';
	}

	protected function getProviderName(): string {
		return 'Google';
	}

	protected function getClientIdConfigKey(): string {
		return 'google_oauth_client_id';
	}

	protected function getClientSecretConfigKey(): string {
		return 'google_oauth_client_secret';
	}

	protected function getTokenEndpoint(): ?string {
		return 'https://oauth2.googleapis.com/token';
	}

	protected function buildAuthorizationCodeRequestOptions(string $clientId, string $clientSecret, string $code): array {
		return [
			'content-type' => 'application/json',
			'body' => json_encode([
				'client_id' => $clientId,
				'client_secret' => $clientSecret,
				'grant_type' => 'authorization_code',
				'redirect_uri' => $this->getRedirectUrl(),
				'code' => $code,
			], JSON_THROW_ON_ERROR),
		];
	}

	protected function buildRefreshTokenRequestOptions(string $clientId, string $clientSecret, string $refreshToken): array {
		return [
			'content-type' => 'application/json',
			'body' => json_encode([
				'client_id' => $clientId,
				'client_secret' => $clientSecret,
				'grant_type' => 'refresh_token',
				'refresh_token' => $refreshToken,
			], JSON_THROW_ON_ERROR),
		];
	}
}
