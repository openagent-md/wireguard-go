package buffer

import "sync"

const (
	min = 2 << 10
	mid = 10 << 10
	max = 65 << 10
)

var _ Source = (*FragmentPool)(nil)

type FragmentPool struct {
	minPool sync.Pool
	midPool sync.Pool
	maxPool sync.Pool
}

type poolRecycler struct {
	*sync.Pool
}

func (p *poolRecycler) Recycle(b *Buffer) {
	p.Put(b)
}

func NewFragmentPool() *FragmentPool {
	p := new(FragmentPool)
	p.minPool.New = func() any {
		return &Buffer{data: make([]byte, min), recycler: &poolRecycler{&p.minPool}}
	}
	p.midPool.New = func() any {
		return &Buffer{data: make([]byte, mid), recycler: &poolRecycler{&p.midPool}}
	}
	p.maxPool.New = func() any {
		return &Buffer{data: make([]byte, max), recycler: &poolRecycler{&p.maxPool}}
	}
	return p
}

func (p *FragmentPool) Get(size int) (*Buffer, error) {
	var buf *Buffer
	switch {
	case size <= min:
		buf = p.minPool.Get().(*Buffer)
	case size <= mid:
		buf = p.midPool.Get().(*Buffer)
	case size <= max:
		buf = p.maxPool.Get().(*Buffer)
	default:
		return &Buffer{data: make([]byte, size)}, nil
	}
	buf.data = buf.data[:size]
	return buf, nil
}
