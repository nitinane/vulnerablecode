#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#


from datetime import datetime
from datetime import timedelta
from unittest.mock import patch

from django.db import connection
from django.test import TestCase
from django.utils import timezone
from packageurl import PackageURL
from univers.version_range import VersionRange

from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.importer import PackageCommitPatchData
from vulnerabilities.models import AdvisoryV2
from vulnerabilities.models import ImpactedPackage
from vulnerabilities.models import PackageV2
from vulnerabilities.pipelines.v2_improvers.unfurl_version_range import UnfurlVersionRangePipeline
from vulnerabilities.pipelines.v2_improvers.unfurl_version_range import impacted_package_qs
from vulnerabilities.pipes.advisory import insert_advisory_v2
from vulnerabilities.tests.pipelines import TestLogger


class TestUnfurlVersionRangePipeline(TestCase):
    def setUp(self):
        self.logger = TestLogger()
        self.advisory1 = AdvisoryDataV2(
            summary="Test advisory",
            aliases=["CVE-2025-0001"],
            references=[],
            severities=[],
            weaknesses=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=VersionRange.from_string("vers:npm/>3.2.1|<4.0.0"),
                    fixed_version_range=VersionRange.from_string("vers:npm/4.0.0"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                ),
            ],
            patches=[],
            advisory_id="GHSA-1234",
            date_published=datetime.now() - timedelta(days=10),
            url="https://example.com/advisory",
        )

        self.advisory2 = AdvisoryDataV2(
            summary="Test advisory",
            aliases=["CVE-2025-0001"],
            references=[],
            severities=[],
            weaknesses=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=VersionRange.from_string("vers:npm/>3.2.1|<4.0.0"),
                    fixed_version_range=VersionRange.from_string("vers:npm/4.0.0"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                ),
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=VersionRange.from_string("vers:npm/>4.2.1|<5.0.0"),
                    fixed_version_range=VersionRange.from_string("vers:npm/5.0.0"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                ),
                AffectedPackageV2(
                    package=PackageURL.from_string("pkg:npm/foobar"),
                    affected_version_range=None,
                    fixed_version_range=None,
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[
                        PackageCommitPatchData(
                            vcs_url="https://foobar.vcs/",
                            commit_hash="982f801f",
                        ),
                    ],
                ),
            ],
            patches=[],
            advisory_id="GHSA-1234",
            date_published=datetime.now() - timedelta(days=10),
            url="https://example.com/advisory",
        )

    @patch("vulnerabilities.pipelines.v2_improvers.unfurl_version_range.get_purl_versions")
    def test_affecting_version_range_unfurl(self, mock_fetch):
        insert_advisory_v2(
            advisory=self.advisory1,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )
        self.assertEqual(1, PackageV2.objects.count())
        mock_fetch.return_value = {"3.4.1", "3.9.0", "2.1.0", "4.0.0", "4.1.0"}
        pipeline = UnfurlVersionRangePipeline()
        pipeline.execute()

        advisory = AdvisoryV2.objects.first()
        impact = advisory.impacted_packages.first()

        self.assertEqual(3, PackageV2.objects.count())
        self.assertEqual(1, impact.fixed_by_packages.count())
        self.assertEqual(2, impact.affecting_packages.count())
        self.assertNotEqual(None, impact.last_range_unfurl_at)
        self.assertNotEqual(None, impact.last_successful_range_unfurl_at)

    def test_impacted_package_qs_dont_process_empty_vers(self):
        insert_advisory_v2(
            advisory=self.advisory2,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )

        self.assertEqual(3, ImpactedPackage.objects.count())
        self.assertEqual(2, impacted_package_qs().count())

    def test_impacted_package_qs_cutoff_time(self):
        insert_advisory_v2(
            advisory=self.advisory2,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )
        impact = ImpactedPackage.objects.filter(affecting_vers__isnull=False).first()
        impact.last_range_unfurl_at = timezone.now()
        impact.save()

        self.assertEqual(1, impacted_package_qs().count())

    def test_impacted_package_qs_prioritize_never_unfurled_impact_first(self):
        insert_advisory_v2(
            advisory=self.advisory2,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )
        impact = ImpactedPackage.objects.filter(affecting_vers__isnull=False).first()
        impact.last_range_unfurl_at = timezone.now() - timedelta(days=4)
        impact.save()

        self.assertEqual(2, impacted_package_qs().count())
        first_impact_to_process = impacted_package_qs().first()
        self.assertEqual(None, first_impact_to_process.last_range_unfurl_at)

    def test_impacted_package_reunfurl_vers(self):
        insert_advisory_v2(
            advisory=self.advisory2,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )
        impact = ImpactedPackage.objects.filter(affecting_vers__isnull=False).first()
        impact.last_range_unfurl_at = timezone.now()
        impact.save()

        self.assertEqual(1, impacted_package_qs().count())

    def test_unfurl_timestamp_updates_respect_batch_size_for_exact_versions(self):
        insert_advisory_v2(
            advisory=self.advisory1,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )

        advisory = AdvisoryV2.objects.get()
        impact = advisory.impacted_packages.get()

        impact.affecting_vers = "vers:npm/3.2.1"
        impact.save(update_fields=["affecting_vers"])

        ImpactedPackage.objects.bulk_create(
            [
                ImpactedPackage(
                    advisory=advisory,
                    base_purl=f"pkg:npm/test-package-{index}",
                    affecting_vers="vers:npm/3.2.1",
                )
                for index in range(1000)
            ]
        )

        self.assertEqual(1001, impacted_package_qs().count())

        batch_sizes = []
        table = connection.ops.quote_name(ImpactedPackage._meta.db_table)

        def capture_updates(execute, sql, params, many, context):
            result = execute(sql, params, many, context)

            if (
                sql.lstrip().startswith(f"UPDATE {table}")
                and "last_range_unfurl_at" in sql
                and " IN (" in sql
            ):
                batch_sizes.append(context["cursor"].rowcount)

            return result

        with connection.execute_wrapper(capture_updates):
            UnfurlVersionRangePipeline().execute()

        self.assertTrue(batch_sizes)
        self.assertEqual(1001, sum(batch_sizes))

        self.assertEqual(
            1001,
            ImpactedPackage.objects.filter(
                last_range_unfurl_at__isnull=False,
                last_successful_range_unfurl_at__isnull=False,
            ).count(),
        )

        self.assertLessEqual(
            max(batch_sizes),
            500,
            f"Timestamp update exceeded batch size: {batch_sizes}",
        )
