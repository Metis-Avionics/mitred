#!/bin/bash
B=~/workspace/metis/finish/bounty-max-coverage-2026-12-30/cycles
clone(){ p=$1; url=$2; name=$3; timeout 900 git clone --depth 1 --single-branch -q "https://github.com/$url" "$B/$p/clones/$name" 2>"$B/swarm-lane-19-26/$p-$name.err" && echo "OK $p/$name $(git -C $B/$p/clones/$name rev-parse HEAD 2>/dev/null)" || echo "FAIL $p/$name"; }
clone chainlink smartcontractkit/chainlink chainlink &
clone chainlink smartcontractkit/external-adapters-js external-adapters-js &
clone deriv deriv-com/deriv-api deriv-api &
clone doppler DopplerHQ/cli cli &
clone basecamp basecamp/once-campfire once-campfire &
clone basecamp basecamp/trix trix &
clone basecamp basecamp/writebook writebook &
clone pagerduty rundeck/rundeck-cli rundeck-cli &
clone kubernetes kubernetes/git-sync git-sync &
clone kubernetes kubernetes/kubectl kubectl &
clone cloudflare cloudflare/vinext vinext &
clone wordpress WordPress/WordPress wordpress-core &
clone wordpress wp-cli/wp-cli wp-cli &
wait
clone pagerduty rundeck/rundeck rundeck &
clone kubernetes kubernetes/kubernetes kubernetes &
clone cloudflare cloudflare/workerd workerd &
clone wordpress WordPress/gutenberg gutenberg &
clone deriv deriv-com/deriv-app deriv-app &
wait
echo ALLDONE
