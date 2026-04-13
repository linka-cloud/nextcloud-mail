<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Mail\Integration;

class OpenIdIntegrationRegistry {
	/** @var array<string, AbstractOpenIdIntegration> */
	private array $integrations = [];

	/**
	 * @param list<AbstractOpenIdIntegration> $integrations
	 */
	public function __construct(
		array $integrations,
	) {
		foreach ($integrations as $integration) {
			$this->integrations[$integration->getProviderKey()] = $integration;
		}
	}

	/**
	 * @return list<AbstractOpenIdIntegration>
	 */
	public function all(): array {
		return array_values($this->integrations);
	}

	public function get(string $provider): ?AbstractOpenIdIntegration {
		return $this->integrations[$provider] ?? null;
	}
}
