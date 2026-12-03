from bbot.modules.dnsbrute_queue import DNSBruteQueue


def test_new_parent_catches_up_before_older_parent_advances():
    queue = DNSBruteQueue(23000)
    assert queue.add("a.example.com", object())
    first = queue.reserve(5000, 5)
    assert [(item[0], item[1:3]) for item in first] == [("a.example.com", (0, 5000))]
    queue.complete(first[0])

    assert queue.add("b.example.com", object())
    assert not queue.add("b.example.com", object())
    catch_up = queue.reserve(5000, 5)
    assert [(item[0], item[1:3]) for item in catch_up] == [("b.example.com", (0, 5000))]
    queue.complete(catch_up[0])
    shared = queue.reserve(5000, 5)
    assert [(item[0], item[1:3]) for item in shared] == [
        ("a.example.com", (5000, 7500)),
        ("b.example.com", (5000, 7500)),
    ]


def test_five_equal_parents_share_one_5000_name_round():
    queue = DNSBruteQueue(107178)
    for index in range(5):
        queue.add(f"{index}.example.com", object())
    batch = queue.reserve(5000, 5)
    assert len(batch) == 5
    assert all((start, end) == (0, 1000) for _parent, start, end, _event, _order in batch)
    for item in batch:
        queue.complete(item)
    assert set(queue.positions.values()) == {1000}


def test_queue_respects_child_limit_and_retries_failed_batch():
    queue = DNSBruteQueue(107178)
    queue.add("child.example.com", object(), limit=2000)
    reservation = queue.reserve(5000, 5)[0]
    queue.retry(reservation)
    again = queue.reserve(5000, 5)[0]
    assert again[1:3] == (0, 5000)
    queue.complete(again)
    assert queue.positions["child.example.com"] == 2000
    assert not queue


def test_late_parent_preempts_partly_completed_round():
    queue = DNSBruteQueue(23000)
    for index in range(5):
        queue.add(f"{index}.example.com", object())
    batch = queue.reserve(5000, 5)
    for item in batch:
        queue.complete(item)
    queue.add("late.example.com", object())
    assert queue.reserve(5000, 5)[0][:3] == ("late.example.com", 0, 1000)


def test_few_parents_use_full_vocabulary_without_rechecking_words():
    queue = DNSBruteQueue(107178)
    for parent in ("halborn.com", "guardian.security"):
        queue.add(parent, object())
    seen = {parent: set() for parent in queue.events}
    rounds = 0
    while queue:
        rounds += 1
        for reservation in queue.reserve(5000, 5):
            parent, start, end, *_ = reservation
            assert not seen[parent].intersection(range(start, end))
            seen[parent].update(range(start, end))
            queue.complete(reservation)
    assert rounds < 100
    assert all(len(words) == 107178 for words in seen.values())


def test_many_parents_share_rounds_and_new_parent_catches_up():
    queue = DNSBruteQueue(107178)
    for index in range(200):
        queue.add(f"host{index}.halborn.com", object())
    for _ in range(40):
        batch = queue.reserve(5000, 5)
        assert len(batch) == 5
        assert sum(end - start for _, start, end, *_ in batch) <= 5000
        for reservation in batch:
            queue.complete(reservation)
    assert set(queue.positions.values()) == {1000}
    queue.add("late.hacktricks-training.com", object())
    late = queue.reserve(5000, 5)
    assert [entry[:3] for entry in late] == [("late.hacktricks-training.com", 0, 1000)]
    queue.complete(late[0])
    next_round = queue.reserve(5000, 5)
    assert len(next_round) == 5
    assert all(start == 1000 for _, start, *_ in next_round)


def test_large_parent_count_still_fits_the_round_budget():
    queue = DNSBruteQueue(107178)
    for index in range(1000):
        queue.add(f"host{index}.guardian.security", object())
    for _ in range(200):
        batch = queue.reserve(5000, 5)
        assert len(batch) == 5
        assert sum(end - start for _, start, end, *_ in batch) == 5000
        for reservation in batch:
            queue.complete(reservation)
    assert set(queue.positions.values()) == {1000}


def test_dnsbrute_background_brute_force_counts_as_pending_work():
    import asyncio
    from bbot.modules.dnsbrute import dnsbrute

    async def check():
        module = object.__new__(dnsbrute)
        module._task_counter = type("Counter", (), {"value": 0})()
        module._incoming_event_queue = asyncio.Queue()
        module._outgoing_event_queue = asyncio.Queue()
        module.worker_task = None
        assert module.has_pending_work is False
        release = asyncio.Event()
        module.worker_task = asyncio.create_task(release.wait())
        await asyncio.sleep(0)
        assert module.has_pending_work is True
        release.set()
        await module.worker_task
        assert module.has_pending_work is False

    asyncio.run(check())


def test_sparse_resume_retries_hole_once_then_continues_unasked_suffix():
    queue = DNSBruteQueue(10)
    queue.add("example.com", object(), limit=10, start=1, frontier=5, holes=[1, 3])
    seen = []
    while queue:
        reservation = queue.reserve(10, 1)[0]
        seen.append(reservation[1:3])
        queue.complete(reservation, unanswered=[1] if reservation[1] == 1 else [])
    assert seen == [(1, 2), (3, 4), (5, 10)]
    assert queue.frontiers["example.com"] == 10
    assert queue.holes["example.com"] == {1}
    assert queue.covered["example.com"] == 1
    assert not queue.sparse_overflow

    later = DNSBruteQueue(10)
    later.add("example.com", object(), limit=10, start=1, frontier=10, holes=[1])
    retry = later.reserve(10, 1)[0]
    assert retry[1:3] == (1, 2)
    later.complete(retry)
    assert later.covered["example.com"] == 10
    assert not later


def test_sparse_hole_overflow_stops_without_advancing_cursor():
    queue = DNSBruteQueue(100)
    queue.add("example.com", object())
    reservation = queue.reserve(100, 1)[0]
    queue.complete(reservation, unanswered=range(65))
    assert queue.sparse_overflow == {"example.com"}
    assert queue.frontiers["example.com"] == 0
    assert queue.covered["example.com"] == 0
    assert not queue


def test_sparse_scan_wide_cap_and_wildcard_retry_do_not_infer_answers():
    queue = DNSBruteQueue(100)
    for index in range(64):
        queue.add(f"p{index}.example.com", object(), frontier=64, holes=list(range(64)))
    assert queue.hole_count == 4096
    wildcard = queue.reserve(1, 1)[0]
    queue.complete(wildcard, limited=True, checked=1)
    assert queue.hole_count == 4096
    assert queue.covered[wildcard[0]] == 0

    queue.add("overflow.example.com", object())
    reservations = queue.reserve(100, 65)
    reservation = next(item for item in reservations if item[0] == "overflow.example.com")
    queue.complete(reservation, unanswered=[0])
    assert queue.sparse_overflow == {"overflow.example.com"}
    assert queue.frontiers["overflow.example.com"] == 0


def test_unsubmitted_or_wildcard_limited_hole_stays_unanswered():
    unsubmitted = DNSBruteQueue(10)
    unsubmitted.add("example.com", object(), frontier=5, holes=[1])
    reservation = unsubmitted.reserve(10, 1)[0]
    unsubmitted.complete(reservation, checked=0)
    assert unsubmitted.holes["example.com"] == {1}
    assert unsubmitted.covered["example.com"] == 1
    assert unsubmitted.frontiers["example.com"] == 5

    wildcard = DNSBruteQueue(10)
    wildcard.add("example.com", object(), frontier=5, holes=[1])
    reservation = wildcard.reserve(10, 1)[0]
    wildcard.complete(reservation, checked=1, limited=True)
    assert wildcard.holes["example.com"] == {1}
    assert wildcard.covered["example.com"] == 1
    assert wildcard.frontiers["example.com"] == 5
