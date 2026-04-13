<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2022 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Mail\Listener;

use OCA\Mail\Events\BeforeImapClientCreated;
use OCA\Mail\Integration\OpenIdIntegrationRegistry;
use OCA\Mail\Service\AccountService;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;

/**
 * @template-implements IEventListener<Event|BeforeImapClientCreated>
 */
class OauthTokenRefreshListener implements IEventListener {
	private OpenIdIntegrationRegistry $openIdIntegrations;
	private AccountService $accountService;
	public function __construct(OpenIdIntegrationRegistry $openIdIntegrations,
		AccountService $accountService) {
		$this->openIdIntegrations = $openIdIntegrations;
		$this->accountService = $accountService;
	}

	#[\Override]
	public function handle(Event $event): void {
		if (!($event instanceof BeforeImapClientCreated)) {
			return;
		}

		foreach ($this->openIdIntegrations->all() as $integration) {
			if (!$integration->matchesAccount($event->getAccount())) {
				continue;
			}

			$updated = $integration->refresh($event->getAccount());
			$this->accountService->update($updated->getMailAccount());
			return;
		}
	}
}
