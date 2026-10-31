# Plan-time tests for the VPC module. A mock provider keeps these offline and
# fast: they assert the guardrails the module promises, not AWS behaviour.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = {
      names = ["us-east-1a", "us-east-1b", "us-east-1c"]
    }
  }
}

variables {
  name       = "guardrails-test"
  cidr_block = "10.99.0.0/16"
  az_count   = 2
  tags       = { Environment = "test" }
}

run "dns_is_always_enabled" {
  command = plan

  assert {
    condition     = aws_vpc.this.enable_dns_support == true && aws_vpc.this.enable_dns_hostnames == true
    error_message = "VPC DNS support must not be switchable off: endpoints, RDS and EKS all depend on it."
  }
}

run "one_subnet_per_availability_zone" {
  command = plan

  assert {
    condition     = length(aws_subnet.public) == 2 && length(aws_route_table_association.public) == 2
    error_message = "Expected one public subnet and one association per AZ."
  }
}

run "subnets_do_not_hand_out_public_ips" {
  command = plan

  assert {
    condition     = alltrue([for s in aws_subnet.public : s.map_public_ip_on_launch == false])
    error_message = "map_public_ip_on_launch must stay false; public IPs are opt-in per workload."
  }
}

run "default_security_group_has_no_rules" {
  command = plan

  assert {
    condition     = length(aws_default_security_group.this.ingress) == 0 && length(aws_default_security_group.this.egress) == 0
    error_message = "The default security group must be declared with empty rule sets so Terraform removes out-of-band rules."
  }
}

run "default_route_points_at_the_gateway" {
  command = plan

  # Only configured values are asserted: the gateway id is computed, so it is
  # unknown at plan time and must not appear in a condition.
  assert {
    condition     = aws_route.internet.destination_cidr_block == "0.0.0.0/0"
    error_message = "Public subnets need an explicit default route."
  }
}

run "rejects_an_impossible_cidr" {
  command = plan

  variables {
    cidr_block = "10.0.0.0/33"
  }

  expect_failures = [var.cidr_block]
}

run "rejects_an_out_of_range_az_count" {
  command = plan

  variables {
    az_count = 9
  }

  expect_failures = [var.az_count]
}
