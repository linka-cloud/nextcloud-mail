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

class MicrosoftIntegration extends AbstractOpenIdIntegration {
	public function getProviderKey(): string {
		return 'microsoft';
	}

	public function __construct(ITimeFactory $timeFactory,
		IConfig $config,
		ICrypto $crypto,
		IClientService $clientService,
		IURLGenerator $urlGenerator,
		LoggerInterface $logger) {
		parent::__construct($timeFactory, $config, $crypto, $clientService, $urlGenerator, $logger);
	}

	protected function configureProvider(array $providerValues): void {
		$tenantId = $providerValues['tenantId'] ?? null;
		if ($tenantId !== null) {
			$this->getConfig()->setAppValue(
				\OCA\Mail\AppInfo\Application::APP_ID,
				'microsoft_oauth_tenant_id',
				$tenantId
			);
		}
	}

	protected function unlinkProvider(): void {
		$this->getConfig()->deleteAppValue(
			\OCA\Mail\AppInfo\Application::APP_ID,
			'microsoft_oauth_tenant_id',
		);
	}

	public function getTenantId(): ?string {
		return $this->getConfig()->getAppValue(\OCA\Mail\AppInfo\Application::APP_ID, 'microsoft_oauth_tenant_id', 'common');
	}

	protected function matchesOpenIdAccount(Account $account): bool {
		return $account->getMailAccount()->getInboundHost() === 'outlook.office365.com'
			&& $account->getMailAccount()->getAuthMethod() === 'xoauth2';
	}

	protected function getProviderName(): string {
		return 'Microsoft';
	}

	protected function getClientIdConfigKey(): string {
		return 'microsoft_oauth_client_id';
	}

	protected function getClientSecretConfigKey(): string {
		return 'microsoft_oauth_client_secret';
	}

	protected function getTokenEndpoint(): ?string {
		$tenantId = $this->getTenantId();
		if (empty($tenantId)) {
			return null;
		}

		return "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token";
	}

	protected function buildAuthorizationCodeRequestOptions(string $clientId, string $clientSecret, string $code): array {
		return [
			'form_params' => [
				'client_id' => $clientId,
				'client_secret' => $clientSecret,
				'grant_type' => 'authorization_code',
				'redirect_uri' => $this->getRedirectUrl(),
				'code' => $code,
			],
		];
	}

	protected function buildRefreshTokenRequestOptions(string $clientId, string $clientSecret, string $refreshToken): array {
		return [
			'content-type' => 'application/json',
			'form_params' => [
				'client_id' => $clientId,
				'client_secret' => $clientSecret,
				'grant_type' => 'refresh_token',
				'refresh_token' => $refreshToken,
			],
		];
	}
}
