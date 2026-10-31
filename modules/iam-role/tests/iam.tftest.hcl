# Trust policy and permission scope are the two failure modes worth testing.
# The policy document data source is overridden so the assertion is about the
# module's wiring, not about the AWS provider's JSON encoder.
mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  name                 = "guardrails-test-app"
  assume_role_services = ["ec2.amazonaws.com"]
  statements = [
    {
      sid       = "ReadArtifacts"
      actions   = ["s3:GetObject", "s3:ListBucket"]
      resources = ["arn:aws:s3:::guardrails-test-bucket", "arn:aws:s3:::guardrails-test-bucket/*"]
    }
  ]
  tags = {
    Environment = "test"
    Owner       = "platform-team"
    ManagedBy   = "terraform"
    CostCenter  = "cc-1042"
  }
}

run "session_duration_defaults_to_one_hour" {
  command = plan

  assert {
    condition     = aws_iam_role.this.max_session_duration == 3600
    error_message = "Long lived sessions are the default risk; one hour unless a workload asks for more."
  }
}

run "trust_policy_is_wired_from_the_service_principal" {
  command = plan

  override_data {
    target = data.aws_iam_policy_document.assume_role
    values = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"ec2.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}"
    }
  }

  assert {
    condition     = strcontains(aws_iam_role.this.assume_role_policy, "ec2.amazonaws.com")
    error_message = "The assume role policy must carry the requested service principal."
  }
}

run "policy_is_attached_to_the_role" {
  command = plan

  assert {
    condition     = aws_iam_role_policy_attachment.this.role == aws_iam_role.this.name
    error_message = "The managed policy must be attached; an unattached policy grants nothing and hides intent."
  }
}

run "wildcard_principal_is_rejected" {
  command = plan

  variables {
    assume_role_services = ["*"]
  }

  expect_failures = [var.assume_role_services]
}

run "wildcard_action_is_rejected" {
  command = plan

  variables {
    statements = [
      {
        actions   = ["*"]
        resources = ["*"]
      }
    ]
  }

  expect_failures = [var.statements]
}

run "session_duration_ceiling_is_enforced" {
  command = plan

  variables {
    max_session_duration = 43201
  }

  expect_failures = [var.max_session_duration]
}
