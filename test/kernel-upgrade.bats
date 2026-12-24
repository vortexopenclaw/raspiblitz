#!/usr/bin/env bats

@test "APT baseline holds back a new kernel ABI dependency" {
  run python3 "$BATS_TEST_DIRNAME/kernel_upgrade_solver.py" KernelUpgradeSolver.test_baseline_holds_new_abi
  echo "$output"
  [ "$status" -eq 0 ]
}

@test "Production upgrade commands consume a new kernel ABI dependency" {
  run python3 "$BATS_TEST_DIRNAME/kernel_upgrade_solver.py" KernelUpgradeSolver.test_production_consumes_new_abi
  echo "$output"
  [ "$status" -eq 0 ]
}

@test "APT upgrade does not remove packages to resolve new dependencies" {
  run python3 "$BATS_TEST_DIRNAME/kernel_upgrade_solver.py" KernelUpgradeSolver.test_no_removals_for_conflicting_dependency
  echo "$output"
  [ "$status" -eq 0 ]
}

@test "APT upgrade respects a held kernel metapackage" {
  run python3 "$BATS_TEST_DIRNAME/kernel_upgrade_solver.py" KernelUpgradeSolver.test_respects_package_hold
  echo "$output"
  [ "$status" -eq 0 ]
}

@test "Image builder refuses to remove an already broken package" {
  run python3 "$BATS_TEST_DIRNAME/kernel_upgrade_solver.py" KernelUpgradeSolver.test_broken_package_cannot_be_removed_during_build
  echo "$output"
  [ "$status" -eq 0 ]
}

@test "Pi firmware preparation stops on failure and requests a reboot only on success" {
  # Bats 1.2.1 on Ubuntu 22.04 does not provide BATS_TEST_TMPDIR.
  local tmp step
  tmp=$(mktemp -d)
  step="$tmp/firmware"
  sed -n '/RaspberryPi 5 detected with old firmware/,/^  else$/p' \
    "$BATS_TEST_DIRNAME/../home.admin/_bootstrap.sh" | sed '$d' > "$step"
  grep -q 'systemInitReboot=1' "$step"

  cat > "$tmp/check" <<'SH'
stage() {
  printf '%s\n' "$1" >> "$events"
  [ "$1" != "$fail" ]
}
apt-get() {
  case " $* " in
    *" update "*) stage update ;;
    *" upgrade "*) stage upgrade ;;
    *" install "*) stage install ;;
    *) exit 99 ;;
  esac
}
rpi-eeprom-update() { stage eeprom; }
systemInitReboot=0
firmwareBuildNumber=0
logFile=/dev/null
source "$1"
echo "$systemInitReboot"
SH
  local stage_name
  for stage_name in update upgrade install eeprom ok; do
    run env fail="$stage_name" events="$step.$stage_name" bash "$tmp/check" "$step"
    [ "$status" -eq 0 ]
    if [ "$stage_name" = ok ]; then
      [ "$output" = 1 ]
      [ "$(xargs < "$step.$stage_name")" = 'update upgrade install eeprom' ]
    else
      [ "$output" = 0 ]
      [ "$(tail -n1 "$step.$stage_name")" = "$stage_name" ]
    fi
  done
  rm -rf "$tmp"
}
