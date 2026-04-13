<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Mail\Integration;

use Exception;
use OCA\Mail\Account;
use OCA\Mail\AppInfo\Application;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\Http\Client\IClientService;
use OCP\IConfig;
use OCP\IURLGenerator;
use OCP\Security\ICrypto;
use Psr\Log\LoggerInterface;
use function json_decode;

abstract class AbstractOpenIdIntegration {
	public function __construct(
		private ITimeFactory $timeFactory,
		private IConfig $config,
		private ICrypto $crypto,
		private IClientService $clientService,
		private IURLGenerator $urlGenerator,
		private LoggerInterface $logger,
	) {
	}

	/**
	 * Configure client credentials and optional provider-specific values.
	 *
	 * @param array<string, string|null> $providerValues
	 */
	public function configure(string $clientId, string $clientSecret, array $providerValues = []): void {
		$this->configureProvider($providerValues);
		$this->setClientCredentials($clientId, $clientSecret);
	}

	public function unlink(): void {
		$this->unlinkProvider();
		$this->clearClientCredentials();
	}

	public function getClientId(): ?string {
		$value = $this->config->getAppValue(Application::APP_ID, $this->getClientIdConfigKey());
		if ($value === '') {
			return null;
		}

		return $value;
	}

	public function finishConnect(Account $account, string $code): Account {
		$tokenEndpoint = $this->getTokenEndpoint();
		$credentials = $this->getClientCredentials();
		if ($tokenEndpoint === null || $credentials === null) {
			$this->logger->critical('Can not finish ' . $this->getProviderName() . ' account linking due to missing client secrets');
			return $account;
		}

		[$clientId, $clientSecret] = $credentials;
		$httpClient = $this->clientService->newClient();
		try {
			$response = $httpClient->post($tokenEndpoint, $this->buildAuthorizationCodeRequestOptions($clientId, $clientSecret, $code));
		} catch (Exception $e) {
			$this->logger->error('Could not link ' . $this->getProviderName() . ' account: ' . $e->getMessage(), [
				'exception' => $e,
			]);
			return $account;
		}

		$data = json_decode($response->getBody(), true, 512, JSON_THROW_ON_ERROR);

		return $this->storeTokens($account, $data, true);
	}

	public function refresh(Account $account): Account {
		$oauthRefreshToken = $account->getMailAccount()->getOauthRefreshToken();
		if ($account->getMailAccount()->getOauthTokenTtl() === null || $oauthRefreshToken === null) {
			return $account;
		}

		if ($this->timeFactory->getTime() <= ($account->getMailAccount()->getOauthTokenTtl() - 60)) {
			return $account;
		}

		$tokenEndpoint = $this->getTokenEndpoint();
		$credentials = $this->getClientCredentials();
		if ($tokenEndpoint === null || $credentials === null) {
			return $account;
		}

		[$clientId, $clientSecret] = $credentials;
		$refreshToken = $this->crypto->decrypt($oauthRefreshToken);
		$httpClient = $this->clientService->newClient();
		try {
			$response = $httpClient->post($tokenEndpoint, $this->buildRefreshTokenRequestOptions($clientId, $clientSecret, $refreshToken));
		} catch (Exception $e) {
			$this->logger->warning('Could not refresh ' . $this->getProviderName() . ' OAuth token for account {accountId}: ' . $e->getMessage(), [
				'exception' => $e,
				'accountId' => $account->getId(),
			]);
			return $account;
		}

		$data = json_decode($response->getBody(), true, 512, JSON_THROW_ON_ERROR);

		return $this->storeTokens($account, $data, false);
	}

	public function getRedirectUrl(): string {
		return $this->urlGenerator->linkToRouteAbsolute('mail.openIdIntegration.oauthRedirect', [
			'provider' => $this->getProviderKey(),
		]);
	}

	public function matchesAccount(Account $account): bool {
		return $this->matchesOpenIdAccount($account);
	}

	protected function setClientCredentials(string $clientId, string $clientSecret): void {
		$this->config->setAppValue(Application::APP_ID, $this->getClientIdConfigKey(), $clientId);
		$this->config->setAppValue(
			Application::APP_ID,
			$this->getClientSecretConfigKey(),
			$this->crypto->encrypt($clientSecret),
		);
	}

	protected function clearClientCredentials(): void {
		$this->config->deleteAppValue(Application::APP_ID, $this->getClientIdConfigKey());
		$this->config->deleteAppValue(Application::APP_ID, $this->getClientSecretConfigKey());
	}

	protected function getConfig(): IConfig {
		return $this->config;
	}

	/**
	 * Store provider-specific settings required before token operations.
	 * Example: Microsoft stores `tenantId`, Google uses no extra values.
	 *
	 * @param array<string, string|null> $providerValues
	 */
	protected function configureProvider(array $providerValues): void {
	}

	/**
	 * Remove provider-specific settings that are not part of the shared client credentials.
	 */
	protected function unlinkProvider(): void {
	}

	/**
	 * Human-readable provider name used in log messages.
	 */
	abstract protected function getProviderName(): string;

	abstract public function getProviderKey(): string;

	/**
	 * Check whether the account belongs to this provider's XOAUTH2 setup.
	 */
	abstract protected function matchesOpenIdAccount(Account $account): bool;

	/**
	 * App config key for the provider client id.
	 * Example: `google_oauth_client_id`.
	 */
	abstract protected function getClientIdConfigKey(): string;

	/**
	 * App config key for the provider client secret.
	 * Example: `google_oauth_client_secret`.
	 */
	abstract protected function getClientSecretConfigKey(): string;

	/**
	 * Provider token endpoint.
	 * Example: `https://oauth2.googleapis.com/token`.
	 */
	abstract protected function getTokenEndpoint(): ?string;

	/**
	 * Build the request options for exchanging an authorization code.
	 * Example return values:
	 * - `['body' => '{...}']` for JSON-based providers
	 * - `['form_params' => [...]]` for form-encoded providers
	 *
	 * @return array<string, mixed>
	 */
	abstract protected function buildAuthorizationCodeRequestOptions(string $clientId, string $clientSecret, string $code): array;

	/**
	 * Build the request options for exchanging a refresh token.
	 * Example return values:
	 * - `['body' => '{...}']` for JSON-based providers
	 * - `['form_params' => [...]]` for form-encoded providers
	 *
	 * @return array<string, mixed>
	 */
	abstract protected function buildRefreshTokenRequestOptions(string $clientId, string $clientSecret, string $refreshToken): array;

	private function getClientCredentials(): ?array {
		$clientId = $this->getClientId();
		$encryptedClientSecret = $this->config->getAppValue(Application::APP_ID, $this->getClientSecretConfigKey());
		if (empty($clientId) || empty($encryptedClientSecret)) {
			return null;
		}

		return [$clientId, $this->crypto->decrypt($encryptedClientSecret)];
	}

	private function storeTokens(Account $account, array $data, bool $storeRefreshToken): Account {
		if ($storeRefreshToken && isset($data['refresh_token'])) {
			$account->getMailAccount()->setOauthRefreshToken($this->crypto->encrypt($data['refresh_token']));
		}

		$account->getMailAccount()->setOauthAccessToken($this->crypto->encrypt($data['access_token']));
		$account->getMailAccount()->setOauthTokenTtl($this->timeFactory->getTime() + $data['expires_in']);

		return $account;
	}
}
