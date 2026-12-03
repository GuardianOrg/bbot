"""Fair, bounded wordlist progress across observed DNS parents."""

import heapq

MAX_HOLES_PER_PARENT = 64
MAX_HOLES_PER_SCAN = 4096


class DNSBruteQueue:
    def __init__(self, word_count):
        self.word_count = word_count
        self.events = {}
        self.positions = {}
        # Words before this offset all got a DNS answer: the safe point to resume from.
        self.covered = {}
        # Frontier is the exclusive end of completed submissions. Holes below it are
        # words for which A or AAAA still has no DNS answer.
        self.frontiers = {}
        self.holes = {}
        self.pending_holes = {}
        self.sparse_overflow = set()
        self.hole_count = 0
        self.limits = {}
        self.limited = set()
        # Parents dropped before their limit: their remaining words are neither asked nor covered.
        self.stopped = set()
        self._heap = []
        self._order = 0

    def add(self, parent, event, *, limit=None, start=0, frontier=None, holes=()):
        """Queue a parent, retrying known unanswered words before its unasked suffix."""
        if parent in self.events:
            return False
        self.events[parent] = event
        self.limits[parent] = min(self.word_count, limit or self.word_count)
        frontier = start if frontier is None else frontier
        if not 0 <= frontier <= self.limits[parent] or any(not 0 <= hole < frontier for hole in holes):
            raise ValueError(f"invalid sparse DNS cursor for {parent}")
        self.frontiers[parent] = min(max(0, int(frontier)), self.limits[parent])
        self.holes[parent] = set(holes)
        self.hole_count += len(self.holes[parent])
        self.pending_holes[parent] = sorted(holes)
        self.positions[parent] = self.pending_holes[parent][0] if holes else self.frontiers[parent]
        self.covered[parent] = min(self.holes[parent], default=self.frontiers[parent])
        if self.positions[parent] < self.limits[parent]:
            heapq.heappush(self._heap, (self.positions[parent], self._order, parent))
        self._order += 1
        return True

    def __bool__(self):
        return bool(self._heap)

    def reserve(self, batch_size, max_parents):
        if not self._heap:
            return []
        selected = [heapq.heappop(self._heap) for _ in range(min(max_parents, len(self._heap)))]
        # Give lagging parents priority. A newly observed parent catches up
        # before an older parent advances farther into the wordlist.
        lowest = selected[0][0]
        lagging = [entry for entry in selected if entry[0] == lowest]
        for entry in selected[len(lagging) :]:
            heapq.heappush(self._heap, entry)
        next_position = self._heap[0][0] if self._heap else self.word_count
        width = max(1, batch_size // len(lagging))
        if next_position > lowest:
            width = min(width, next_position - lowest)
        end = min(self.word_count, lowest + width)
        return [
            (parent, lowest, min(end, lowest + 1) if self.pending_holes[parent] else end, self.events[parent], order)
            for _, order, parent in lagging
        ]

    def complete(self, reservation, *, limited=False, checked=None, answered=None, unanswered=()):
        """Record completed submissions and unresolved words; never infer absence from silence."""
        parent, start, end, _event, order = reservation
        if checked is not None:
            end = min(end, start + checked)
        end = min(end, self.limits[parent])
        if answered is not None and not unanswered:
            unanswered = range(start + answered, end)
        unresolved = set(unanswered)
        if self.pending_holes[parent]:
            # A resumed hole gets one bounded retry in this run. It remains in the
            # receipt if either record type failed or no query could be submitted.
            self.pending_holes[parent].pop(0)
            if end > start and not limited and start not in unresolved:
                self.holes[parent].discard(start)
                self.hole_count -= 1
        else:
            new_holes = unresolved - self.holes[parent]
            if (
                len(self.holes[parent]) + len(new_holes) > MAX_HOLES_PER_PARENT
                or self.hole_count + len(new_holes) > MAX_HOLES_PER_SCAN
            ):
                # Do not publish a cursor whose missing answers cannot be represented.
                self.sparse_overflow.add(parent)
                self.stop(parent)
                self.positions[parent] = self.frontiers[parent]
                return
            self.holes[parent].update(unresolved)
            self.hole_count += len(new_holes)
            self.frontiers[parent] = end
        self.covered[parent] = min(self.holes[parent], default=self.frontiers[parent])
        self.positions[parent] = (
            self.pending_holes[parent][0] if self.pending_holes[parent] else self.frontiers[parent]
        )
        if limited:
            self.limited.add(parent)
        if self.positions[parent] < self.limits[parent] and not limited and parent not in self.stopped:
            heapq.heappush(self._heap, (self.positions[parent], order, parent))

    def stop(self, parent):
        """Ask no more words beneath ``parent``; call before completing its reservation."""
        self.stopped.add(parent)

    def retry(self, reservation):
        parent, start, _end, _event, order = reservation
        heapq.heappush(self._heap, (start, order, parent))
