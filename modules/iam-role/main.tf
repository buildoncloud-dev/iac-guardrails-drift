# A role with a narrow trust policy and a scoped managed policy. The two things
# that go wrong in practice are covered by input validation instead of review:
# a wildcard principal in the trust policy, and a wildcard action in the policy.

data "aws_iam_policy_document" "assume_role" {
  dynamic "statement" {
    for_each = toset(var.assume_role_services)

    content {
      sid     = "AssumeRole${replace(statement.value, ".", "")}"
      actions = ["sts:AssumeRole"]

      principals {
        type        = "Service"
        identifiers = [statement.value]
      }
    }
  }
}

data "aws_iam_policy_document" "permissions" {
  dynamic "statement" {
    for_each = var.statements

    content {
      sid       = coalesce(statement.value.sid, "Statement${statement.key}")
      effect    = "Allow"
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

resource "aws_iam_role" "this" {
  name                 = var.name
  assume_role_policy   = data.aws_iam_policy_document.assume_role.json
  max_session_duration = var.max_session_duration
  permissions_boundary = var.permissions_boundary_arn

  tags = var.tags
}

resource "aws_iam_policy" "this" {
  name   = "${var.name}-policy"
  policy = data.aws_iam_policy_document.permissions.json

  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "this" {
  role       = aws_iam_role.this.name
  policy_arn = aws_iam_policy.this.arn
}
