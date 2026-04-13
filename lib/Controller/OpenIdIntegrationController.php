<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Mail\Controller;

use OCA\Mail\Account;
use OCA\Mail\AppInfo\Application;
use OCA\Mail\Exception\ClientException;
use OCA\Mail\Exception\ServiceException;
use OCA\Mail\Http\JsonResponse;
use OCA\Mail\IMAP\MailboxSync;
use OCA\Mail\Integration\AbstractOpenIdIntegration;
use OCA\Mail\Integration\OpenIdIntegrationRegistry;
use OCA\Mail\Service\AccountService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\OpenAPI;
use OCP\AppFramework\Http\Response;
use OCP\AppFramework\Http\StandaloneTemplateResponse;
use OCP\IRequest;
use Psr\Log\LoggerInterface;
use function filter_var;

#[OpenAPI(scope: OpenAPI::SCOPE_IGNORE)]
class OpenIdIntegrationController extends Controller {
	public function __construct(
		IRequest $request,
		private ?string $userId,
		private OpenIdIntegrationRegistry $integrations,
		private AccountService $accountService,
		private LoggerInterface $logger,
		private MailboxSync $mailboxSync,
	) {
		parent::__construct(Application::APP_ID, $request);
	}

	/**
	 * @param array<string, string|null> $params
	 */
	public function configure(string $provider, string $clientId, string $clientSecret, array $params = []): JsonResponse {
		$integration = $this->integrations->get($provider);
		if ($integration === null) {
			return JsonResponse::fail(null, Http::STATUS_NOT_FOUND);
		}

		if (empty($clientId) || empty($clientSecret)) {
			return JsonResponse::fail(null, Http::STATUS_UNPROCESSABLE_ENTITY);
		}

		$integration->configure($clientId, $clientSecret, $params);

		return JsonResponse::success([
			'clientId' => $clientId,
		]);
	}

	public function unlink(string $provider): JsonResponse {
		$integration = $this->integrations->get($provider);
		if ($integration === null) {
			return JsonResponse::fail(null, Http::STATUS_NOT_FOUND);
		}

		$integration->unlink();

		return JsonResponse::success([]);
	}

	/**
	 * @NoAdminRequired
	 * @NoCSRFRequired
	 */
	public function oauthRedirect(string $provider, ?string $code, ?string $state, ?string $scope, ?string $session_state, ?string $error): Response {
		$integration = $this->integrations->get($provider);
		if ($integration === null) {
			return $this->doneResponse();
		}

		if ($provider === 'google' && $scope === null) {
			return $this->doneResponse();
		}

		if ($this->userId === null) {
			return $this->doneResponse();
		}

		if (!isset($code, $state)) {
			return $this->doneResponse();
		}

		if (!filter_var($state, FILTER_VALIDATE_INT)) {
			$this->logger->warning('Can not link ' . $this->providerName($integration) . ' account due to invalid state/account id {state}', [
				'state' => $state,
			]);

			return $this->doneResponse();
		}

		try {
			$account = $this->accountService->find($this->userId, (int)$state);
		} catch (ClientException $e) {
			$this->logger->warning('Attempted ' . $this->providerName($integration) . ' authentication redirect for account: ' . $e->getMessage(), [
				'exception' => $e,
			]);

			return $this->doneResponse();
		}

		$updated = $integration->finishConnect($account, $code);
		$this->accountService->update($updated->getMailAccount());
		$this->afterFinishConnect($provider, $account);

		return $this->doneResponse();
	}

	private function afterFinishConnect(string $provider, Account $account): void {
		if ($provider !== 'google') {
			return;
		}

		try {
			$this->mailboxSync->sync($account, $this->logger);
		} catch (ServiceException $e) {
			$this->logger->error('Failed syncing the newly created account' . $e->getMessage(), [
				'exception' => $e,
			]);
		}
	}

	private function providerName(AbstractOpenIdIntegration $integration): string {
		return ucfirst($integration->getProviderKey());
	}

	private function doneResponse(): Response {
		return new StandaloneTemplateResponse(
			Application::APP_ID,
			'oauth_done',
			[],
			'guest',
		);
	}
}
