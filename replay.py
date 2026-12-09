class ReplayWindow:
    def __init__(self, size=64):
        self.size = size
        self.mask = (1 << size) - 1
        self.highest = -1          # nothing seen yet
        self.bits = 0              # bit i set means (highest - i) was seen

    def check(self, counter):
        """Return True if this counter could be accepted. Never changes state."""
        if counter > self.highest:
            return True
        diff = self.highest - counter
        if diff >= self.size:
            return False           # too old
        return not (self.bits & (1 << diff))

    def update(self, counter):
        """Record an authenticated counter."""
        if counter > self.highest:
            shift = counter - self.highest
            if shift >= self.size:
                self.bits = 1
            else:
                self.bits = ((self.bits << shift) & self.mask) | 1
            self.highest = counter
        else:
            diff = self.highest - counter
            if diff < self.size:
                self.bits |= 1 << diff