PAPER=paper
DOCKER ?= docker

.PHONY: all docker clean

all: $(PAPER).pdf

$(PAPER).pdf: $(PAPER).tex
	latexmk -pdf $(PAPER).tex

docker:
	$(DOCKER) run --rm -v $$(pwd):/mnt -w /mnt -u $$(id -u):$$(id -g) danteev/texlive:latest \
		latexmk -pdf $(PAPER).tex

clean:
	latexmk -C $(PAPER).tex
