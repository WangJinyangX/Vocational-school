"""Check required scenarios from the current test run, including individual skips."""
from pathlib import Path
import json
import sys
import xml.etree.ElementTree as ET

# A different test cannot stand in for any of these regression scenarios.
REQUIRED = {
    'database': {
        'CatalogPersistenceTest': {'publishScopeAndVersionPersistInPostgres', 'registrationRejectsUnknownRoleAndSessionRequiresCsrf'},
        'CommercePersistenceTest': {'concurrentPaymentAndRefundPreserveDistinctEntitlements'},
        'HistoricalAvailabilityTest': {'currentImportedUnavailableRightIsListedOnlyToOwnerWithoutGrantingContentOrPurchase', 'exactHistoricalOrderAssociationAndEffectiveMaximumExpiryAreRequiredForOwnLibraryAndAccess', 'importedSaleWindowsAreEnforcedAtQuoteAndPaymentWithoutChangingRecordedRights'},
        'ImportedAssessmentDiscussionTest': {'unsupportedImportedDraftAndFinishedScoreRemainOwnReadableWithoutNewGrades', 'explicitNewAssessmentSupportsDraftVersionObjectiveAndManualGrading', 'historicalOrderRetainsPaidFactCannotReplayAndExpiryAllowsNewOrder', 'originalQuestionBankAndGraderAreTeachingOnlyEvenWithoutPaperSnapshot', 'courseDiscussionUsesEntitlementAnonymityAndOwnHistory'},
        'ImportedCourseHistoryTest': {'coverAndChapterSnapshotPreserveScopeAndRetiredCourseCannotRepublish', 'visibleHistoryIsScopedAndMultipleOrphanNotesAreNotLostOrGrantedMediaRights'},
        'ImportedIdentityMediaTest': {'importedPhoneAliasUsesCanonicalPrincipalAndRetainsCredentialAndDisablement', 'sameUsernamePhoneAndConcurrentCrossAccountClaimsAreUnambiguous'},
        'OperationsPersistenceTest': {'sessionInvalidationRewardsAndSyntheticRetry'},
        'TeachingPersistenceTest': {'transferPreservesHistoricalFeedbackAndExamDraftRequiresMembership'},
        'LearningSearchPersistenceTest': {'currentCourseTextSearchRespectsRightsAndStableReferences'},
    },
    'media database': {
        'MediaPersistenceTest': {'syntheticSilentVideoDerivativeAndRefundAccess', 'optionalSilentAudioRespectsVideoDurationAndMetadata'},
        'ImportedIdentityMediaTest': {'importedOriginalTypesRangePrivacyAndExpiryAreEnforcedWithoutPreviewFallback'},
    },
    'recovery database': {
        'PasswordRecoveryPersistenceTest': {'verifiedAdministratorIssuesAndOwnerRecoversWithSessionInvalidation', 'issuanceRequiresAdminCurrentPasswordAttestationAndActiveNonAdminTarget', 'expiredRevokedAndVersionChangedCodesCannotChangeCredentials', 'concurrentRedemptionConsumesExactlyOneCodeAndCsrfStillRequired'},
    },
    'unit': {'catalog.CourseInputTest': {'trimsAndRecognizesMeaningfulDescription', 'emptyDescriptionIsDraftOnly', 'refusesNegativePriceAndEmptyTitle'}},
    'redaction': {'identity.PasswordRecoveryRedactionTest': {'recoveryDtosDoNotExposeSyntheticSecretsInStringRepresentations'}},
}

BROWSER = {
    ('learning.spec.ts', 'three roles publish, play media, buy, refund, teach, grade and examine'),
    ('password-recovery.spec.ts', 'verified administrator assists password recovery through normal UI'),
}


def backend(directory):
    passed = set()
    for path in directory.glob('TEST-*.xml'):
        root = ET.parse(path).getroot()
        cases = root.findall('testcase')
        if len(cases) != int(root.attrib['tests']) or any(int(root.attrib[k]) for k in ('errors', 'failures', 'skipped')):
            raise ValueError(f'Incomplete suite {path.name}')
        for case in cases:
            key = case.attrib['classname'], case.attrib['name']
            if key in passed or any(case.find(k) is not None for k in ('skipped', 'failure', 'error')):
                raise ValueError(f'Duplicate or unsuccessful test {key}')
            passed.add(key)
    for group, suites in REQUIRED.items():
        required = {('dev.vocschool.' + suite, name) for suite, names in suites.items() for name in names}
        if required - passed:
            raise ValueError(f'Missing {group} cases: {sorted(required - passed)}')
        print(f'{group}: {len(required)} required cases passed')
    print(f'{len(passed)} total backend cases passed')


def browser(report):
    passed = set()
    pending = list(report['suites'])
    while pending:
        suite = pending.pop()
        pending.extend(suite.get('suites', []))
        for spec in suite['specs']:
            key = spec['file'], spec['title']
            if len(spec['tests']) != 1 or key in passed:
                raise ValueError(f'Duplicate or empty browser scenario {key}')
            test = spec['tests'][0]
            if test['expectedStatus'] != 'passed' or [r['status'] for r in test['results']] != ['passed']:
                raise ValueError(f'Unsuccessful browser scenario {key}')
            passed.add(key)
    if report['errors'] or BROWSER - passed:
        raise ValueError(f'Incomplete browser run, missing {sorted(BROWSER - passed)}')
    print(f'{len(passed)} browser scenarios passed')


if __name__ == '__main__':
    kind, path = sys.argv[1:]
    if kind == 'backend':
        backend(Path(path))
    elif kind == 'browser':
        browser(json.loads(Path(path).read_bytes()))
    else:
        raise SystemExit('Expected backend or browser')
