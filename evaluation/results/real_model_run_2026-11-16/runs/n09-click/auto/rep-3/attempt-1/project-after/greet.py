import click


@click.command()
@click.option("--name", default="World", show_default=True, help="Name to greet.")
def greet(name):
    """Print a greeting."""
    click.echo(f"Hello, {name}!")


if __name__ == "__main__":
    greet()
